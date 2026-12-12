using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.FileTriage.Containers;

public static partial class RtfAnalyzer
{
    public static void Analyze(byte[] d, AnalysisResult res)
    {
        var t = Encoding.Latin1.GetString(d);
        var rep = new StructReport("RTF");
        res.Reports.Add(rep);
        int C(string pat) => Regex.Matches(t, pat, RegexOptions.IgnoreCase).Count;
        var objects = C(@"\\object\b");
        var objdata = C(@"\\objdata\b");
        var objupdate = C(@"\\objupdate\b");
        var objclasses = Regex.Matches(t, @"\\objclass\s+([^}\\]+)", RegexOptions.IgnoreCase).Select(m => m.Groups[1].Value.Trim()).Distinct().ToList();
        var hex = Regex.Replace(t, @"[^0-9a-fA-F]", "").ToLowerInvariant();
        var oleHex = hex.Contains("d0cf11e0a1b11ae1");
        var equation = t.Contains("Equation.3", StringComparison.OrdinalIgnoreCase) || hex.Contains(Convert.ToHexString(Encoding.ASCII.GetBytes("Equation.3")).ToLowerInvariant())
                       || t.Contains("Equation Native", StringComparison.OrdinalIgnoreCase);
        var template = Regex.Match(t, @"\\\*\\template\s+([^}]+)", RegexOptions.IgnoreCase);
        rep.Prop("\\object", objects);
        rep.Prop("\\objdata", objdata);
        rep.Prop("\\objupdate (otomatik güncelleme)", objupdate);
        rep.Prop("Nesne sınıfları", objclasses.Count == 0 ? "-" : string.Join(", ", objclasses));
        rep.Prop("Gömülü OLE imzası (hex)", oleHex ? "Var" : "Yok");
        if (template.Success) rep.Prop("Şablon", template.Groups[1].Value.Trim());
        if (!t.StartsWith("{\\rtf1", StringComparison.Ordinal))
            res.Add(Severity.Dusuk, "RTF", "Standart dışı RTF başlığı", "Ayrıştırıcıları şaşırtmak için bozulmuş başlıklar kullanılır.");
        if (equation) res.Add(Severity.Yuksek, "RTF", "Denklem Düzenleyicisi nesnesi (Equation.3)", "CVE-2017-11882 / CVE-2018-0802 istismarlarının tipik taşıyıcısı.");
        if (objupdate > 0) res.Add(Severity.Yuksek, "RTF", "\\objupdate: nesne açılışta otomatik güncellenir", "Kullanıcı etkileşimi olmadan gömülü nesneyi yükler.");
        if (objdata > 0 || oleHex) res.Add(Severity.Orta, "RTF", $"Gömülü nesne verisi ({objdata} \\objdata)", string.Join(", ", objclasses));
        if (template.Success && OfficeIsRemote(template.Groups[1].Value.Trim()))
            res.Add(Severity.Yuksek, "RTF", "Uzak şablon", Defang.DefangUrl(template.Groups[1].Value.Trim()));
        if (Regex.IsMatch(t, @"\\field\b[^}]*\\fldinst[^}]*\bDDE(AUTO)?\b", RegexOptions.IgnoreCase))
            res.Add(Severity.Yuksek, "RTF", "DDE alanı", "Makro olmadan komut çalıştırmak için kullanılır.");
    }

    private static bool OfficeIsRemote(string s) => Office.OfficeAnalyzer.IsRemote(s);
}

public sealed class LnkInfo
{
    public string? Target { get; set; }
    public string? Name { get; set; }
    public string? RelativePath { get; set; }
    public string? WorkingDir { get; set; }
    public string? Arguments { get; set; }
    public string? IconLocation { get; set; }
    public string? ShowCommand { get; set; }
}

public static class LnkAnalyzer
{
    private static readonly string[] Lolbins =
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
        "bitsadmin.exe", "msiexec.exe", "conhost.exe", "forfiles.exe", "curl.exe", "schtasks.exe", "wmic.exe", "explorer.exe", "msbuild.exe", "installutil.exe",
    };

    public static LnkInfo Parse(byte[] d)
    {
        var info = new LnkInfo();
        if (d.Length < 0x4C) throw new InvalidDataException("LNK başlığı kısa.");
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(0x14));
        var show = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(0x3C));
        info.ShowCommand = show switch { 1 => "Normal", 3 => "Büyütülmüş", 7 => "Simge durumunda (gizli)", _ => show.ToString() };
        var unicode = (flags & 0x80) != 0;
        var p = 0x4C;
        if ((flags & 0x01) != 0)
        {
            var idSize = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(p));
            var idList = d.AsSpan(p + 2, Math.Min(idSize, d.Length - p - 2));
            // ID listesinden okunabilir yol parçalarını çıkar (yalnızca bilgi amaçlı)
            var parts = StringExtractor.Extract(idList).Select(s => s.Text).Where(s => s.Contains('.') || s.Contains('\\')).Distinct().Take(8).ToList();
            if (parts.Count > 0) info.Target = string.Join(" | ", parts);
            p += 2 + idSize;
        }
        if ((flags & 0x02) != 0 && p + 4 <= d.Length)
        {
            var size = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(p));
            if (size >= 0x1C && p + size <= d.Length)
            {
                var lbpOff = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(p + 16));
                var suffixOff = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(p + 24));
                var lbp = lbpOff > 0 ? CString(d, p + lbpOff, p + size) : "";
                var suffix = suffixOff > 0 ? CString(d, p + suffixOff, p + size) : "";
                if (lbp.Length > 0) info.Target = lbp + suffix;
            }
            p += Math.Max(size, 4);
        }
        string? Str(uint bit)
        {
            if ((flags & bit) == 0 || p + 2 > d.Length) return null;
            var n = BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(p));
            p += 2;
            var bytes = unicode ? n * 2 : n;
            if (p + bytes > d.Length) bytes = d.Length - p;
            var s = unicode ? Encoding.Unicode.GetString(d, p, bytes & ~1) : Encoding.Latin1.GetString(d, p, bytes);
            p += bytes;
            return s;
        }
        info.Name = Str(0x04);
        info.RelativePath = Str(0x08);
        info.WorkingDir = Str(0x10);
        info.Arguments = Str(0x20);
        info.IconLocation = Str(0x40);
        info.Target ??= info.RelativePath;
        return info;
    }

    private static string CString(byte[] d, int start, int max)
    {
        var e = start;
        while (e < max && e < d.Length && d[e] != 0) e++;
        return Encoding.Latin1.GetString(d, start, e - start);
    }

    public static void Analyze(byte[] d, AnalysisResult res)
    {
        LnkInfo info;
        try { info = Parse(d); }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or IndexOutOfRangeException)
        {
            res.Add(Severity.Orta, "LNK", "Kısayol yapısı bozuk", ex.Message);
            return;
        }
        var rep = new StructReport("LNK");
        res.Reports.Add(rep);
        rep.Prop("Hedef", info.Target ?? "-");
        rep.Prop("Göreli yol", info.RelativePath ?? "-");
        rep.Prop("Çalışma klasörü", info.WorkingDir ?? "-");
        rep.Prop("Argümanlar", info.Arguments ?? "-");
        rep.Prop("Simge", info.IconLocation ?? "-");
        rep.Prop("Açıklama", info.Name ?? "-");
        rep.Prop("Pencere", info.ShowCommand ?? "-");
        rep.TextPreviewTitle = "Çalıştırılacak komut (yalnızca metin)";
        rep.TextPreview = $"{info.Target} {info.Arguments}".Trim();
        res.ExtraTexts.Add(rep.TextPreview);

        res.Add(Severity.Orta, "LNK", "Windows kısayolu", "Kısayollar açıldığında hedef programı argümanlarla çalıştırır; e-postayla gelen .lnk dosyaları sık kullanılan bir saldırı vektörüdür.");
        var all = ((info.Target ?? "") + " " + (info.RelativePath ?? "")).ToLowerInvariant();
        var lol = Lolbins.FirstOrDefault(l => all.Contains(l) || all.Contains(l.Replace(".exe", "")));
        if (lol != null) res.Add(Severity.Yuksek, "LNK", "Kısayol sistem aracını çalıştırıyor: " + lol, info.Arguments ?? "");
        var args = info.Arguments ?? "";
        if (args.Length > 0)
        {
            foreach (var f in ScriptAnalyzer.Indicators(args)) res.Findings.Add(f with { Category = "LNK" });
            if (args.Length > 250) res.Add(Severity.Orta, "LNK", $"Çok uzun argüman ({args.Length} karakter)", "Kısayol özelliklerinde görünmemesi için argümanlar boşluklarla doldurulabilir.");
        }
        if (info.ShowCommand?.Contains("gizli") == true) res.Add(Severity.Dusuk, "LNK", "Pencere simge durumunda başlatılıyor");
        if (info.IconLocation != null && Regex.IsMatch(info.IconLocation, @"\.(pdf|docx?|xlsx?|jpg|png|txt)$|shell32\.dll|imageres\.dll", RegexOptions.IgnoreCase) && lol != null)
            res.Add(Severity.Orta, "LNK", "Simge belge gibi gösteriliyor: " + info.IconLocation);
    }
}

public static partial class ScriptAnalyzer
{
    public const int PreviewMax = 300_000;

    [GeneratedRegex(@"-(e|ec|en|enc|enco|encod|encode|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", RegexOptions.IgnoreCase)]
    private static partial Regex PsEncRx();
    [GeneratedRegex(@"[A-Za-z0-9+/]{200,}={0,2}")]
    private static partial Regex LongB64Rx();
    [GeneratedRegex(@"(?:\d{2,3}\s*,\s*){30,}\d{2,3}")]
    private static partial Regex CharArrayRx();

    public static string Decode(byte[] d)
    {
        if (d.Length >= 2 && d[0] == 0xFF && d[1] == 0xFE) return Encoding.Unicode.GetString(d, 2, d.Length - 2);
        if (d.Length >= 2 && d[0] == 0xFE && d[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(d, 2, d.Length - 2);
        if (d.Length >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) return Encoding.UTF8.GetString(d, 3, d.Length - 3);
        try { return new UTF8Encoding(false, true).GetString(d); }
        catch (DecoderFallbackException) { return Encoding.Latin1.GetString(d); }
    }

    /// <summary>Betik/komut metninde gizleme ve indirme-çalıştırma göstergeleri.</summary>
    public static List<Finding> Indicators(string t)
    {
        var f = new List<Finding>();
        void A(Severity s, string title, string detail = "") => f.Add(new(s, "Betik", title, detail));
        foreach (Match m in PsEncRx().Matches(t))
        {
            var decoded = TryDecodePs(m.Groups[2].Value);
            A(Severity.Yuksek, "PowerShell -EncodedCommand", decoded != null ? "Çözülmüş komut: " + Trunc(decoded, 400) : "Base64 komut çözülemedi.");
        }
        if (Regex.IsMatch(t, @"\bpowershell(\.exe)?\b", RegexOptions.IgnoreCase) && Regex.IsMatch(t, @"-(w|windowstyle)\s+h(idden)?|-nop\b|-noni\b|-ep\s+bypass|-exec(utionpolicy)?\s+bypass", RegexOptions.IgnoreCase))
            A(Severity.Yuksek, "Gizli/kısıtlamasız PowerShell başlatma", "-WindowStyle Hidden / -NoProfile / -ExecutionPolicy Bypass");
        if (Regex.IsMatch(t, @"DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b\s+http|Net\.WebClient|Start-BitsTransfer|bitsadmin\s+/transfer|certutil(\.exe)?\s+.*-urlcache|MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest|URLDownloadToFile|\bcurl(\.exe)?\s+.*http", RegexOptions.IgnoreCase))
            A(Severity.Yuksek, "İnternetten indirme komutu");
        if (Regex.IsMatch(t, @"\bIEX\b|Invoke-Expression|\beval\s*\(|\bExecute(Global)?\s*\(|new\s+Function\s*\(|\.run\s*\(|\bExecute\s+""", RegexOptions.IgnoreCase))
            A(Severity.Orta, "Dinamik kod çalıştırma (eval / IEX / Execute)");
        if (Regex.IsMatch(t, @"WScript\.Shell|Shell\.Application|ActiveXObject|CreateObject\s*\(|GetObject\s*\(", RegexOptions.IgnoreCase))
            A(Severity.Orta, "COM / Windows Script Host nesnesi (komut çalıştırabilir)");
        if (Regex.IsMatch(t, @"\b(mshta|regsvr32|rundll32|certutil|bitsadmin|schtasks|wmic|msiexec)(\.exe)?\b", RegexOptions.IgnoreCase))
            A(Severity.Orta, "Sistem aracı (LOLBin) çağrısı");
        var b64 = LongB64Rx().Matches(t);
        if (b64.Count > 0) A(Severity.Orta, $"Uzun Base64 blok(lar)ı: {b64.Count}", $"En uzunu {b64.Max(m => m.Length):N0} karakter.");
        var fromChar = Regex.Matches(t, @"fromCharCode|\bChrW?\s*\(|\[char\]\s*\d", RegexOptions.IgnoreCase).Count;
        if (fromChar > 10 || CharArrayRx().IsMatch(t)) A(Severity.Orta, "Karakter kodu dizileri (gizleme)", $"{fromChar} adet karakter dönüştürme çağrısı.");
        var concat = Regex.Matches(t, @"[""']\s*[+&]\s*[""']").Count;
        if (concat > 40) A(Severity.Dusuk, $"Yoğun dize birleştirme ({concat})", "Anahtar sözcükleri bölerek tespiti zorlaştırma tekniği.");
        if (Regex.IsMatch(t, @"\^[a-z]\^|[a-z]\^[a-z]\^[a-z]", RegexOptions.IgnoreCase) && t.Contains("cmd", StringComparison.OrdinalIgnoreCase))
            A(Severity.Dusuk, "cmd şapka (^) ile gizleme");
        if (Regex.IsMatch(t, @"CurrentVersion\\Run|schtasks\s+/create|Startup\\", RegexOptions.IgnoreCase))
            A(Severity.Orta, "Kalıcılık (başlangıçta çalışma) göstergesi");
        if (Regex.IsMatch(t, @"vssadmin\s+delete|wbadmin\s+delete|bcdedit.*recoveryenabled", RegexOptions.IgnoreCase))
            A(Severity.Yuksek, "Gölge kopya / yedek silme (fidye yazılımı göstergesi)");
        return f;
    }

    public static string? TryDecodePs(string b64)
    {
        try
        {
            var s = Encoding.Unicode.GetString(Convert.FromBase64String(b64));
            return s.Any(c => c == '\0' || char.IsControl(c) && c is not ('\r' or '\n' or '\t')) ? null : s;
        }
        catch (FormatException) { return null; }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n] + "…";

    public static void Analyze(byte[] d, string ext, AnalysisResult res)
    {
        var text = Decode(d);
        var rep = new StructReport("Betik");
        res.Reports.Add(rep);
        rep.Prop("Uzantı", "." + ext);
        rep.Prop("Satır sayısı", text.Count(c => c == '\n') + 1);
        rep.Prop("En uzun satır", text.Split('\n').Max(l => l.Length).ToString("N0") + " karakter");
        rep.TextPreviewTitle = "İçerik (yalnızca metin olarak gösterilir; çalıştırılmaz)";
        rep.TextPreview = text.Length > PreviewMax ? text[..PreviewMax] + "\n… (kesildi)" : text;
        res.ExtraTexts.Add(text);
        var autoRun = ext is "js" or "jse" or "vbs" or "vbe" or "wsf" or "wsh" or "hta" or "bat" or "cmd" or "sct" or "jar";
        if (autoRun)
            res.Add(Severity.Orta, "Betik", $".{ext} dosyası çift tıklanınca doğrudan çalışır",
                "Windows Script Host / mshta / cmd bu dosyaları doğrudan çalıştırır; e-posta veya indirme yoluyla gelen betikler sık kullanılan bir zararlı taşıyıcısıdır.");
        if (ext is "jse" or "vbe" || text.StartsWith("#@~^", StringComparison.Ordinal))
            res.Add(Severity.Yuksek, "Betik", "Kodlanmış (Script Encoder) betik", "İçerik okunamaz hale getirilmiş.");
        res.Findings.AddRange(Indicators(text));
        if (text.Split('\n').Any(l => l.Length > 5000))
            res.Add(Severity.Dusuk, "Betik", "Aşırı uzun satır(lar)", "Gizlenmiş (obfuscated) kodun tipik görünümü.");
    }
}
