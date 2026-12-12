using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.FileTriage.Office;

public sealed record ExternalRel(string Part, string Type, string Target);

public sealed class OfficeInfo
{
    public string Format { get; set; } = "";
    public bool HasVba { get; set; }
    public List<VbaModule> Modules { get; } = new();
    public List<MacroHit> MacroHits { get; } = new();
    public List<ExternalRel> ExternalRels { get; } = new();
    public bool TemplateInjection { get; set; }
    public bool HasDde { get; set; }
    public List<string> Embedded { get; } = new();
    public List<string> ActiveX { get; } = new();
    public bool HasXlm { get; set; }
    public List<string> XlmSheets { get; } = new();
    public bool Encrypted { get; set; }
    public List<string> Errors { get; } = new();
}

/// <summary>Office belgelerini (OOXML zip ve eski OLE) diske çıkarmadan, bellekte inceler.</summary>
public static partial class OfficeAnalyzer
{
    public const long MaxPartSize = 32L * 1024 * 1024;

    [GeneratedRegex(@"<Relationship\b[^>]*>", RegexOptions.IgnoreCase)]
    private static partial Regex RelRx();
    [GeneratedRegex(@"\b(\w+)\s*=\s*""([^""]*)""")]
    private static partial Regex AttrRx();
    [GeneratedRegex(@"\bDDE(AUTO)?\b", RegexOptions.IgnoreCase)]
    private static partial Regex DdeRx();

    public static bool IsOoxml(ZipArchive zip) =>
        zip.Entries.Any(e => e.FullName == "[Content_Types].xml") &&
        zip.Entries.Any(e => e.FullName.StartsWith("word/") || e.FullName.StartsWith("xl/") || e.FullName.StartsWith("ppt/") || e.FullName == "_rels/.rels");

    public static OfficeInfo AnalyzeOoxml(ZipArchive zip, AnalysisResult res)
    {
        var info = new OfficeInfo();
        var names = zip.Entries.Select(e => e.FullName).ToList();
        info.Format = names.Any(n => n.StartsWith("word/")) ? "Word (OOXML)" : names.Any(n => n.StartsWith("xl/")) ? "Excel (OOXML)" : names.Any(n => n.StartsWith("ppt/")) ? "PowerPoint (OOXML)" : "OOXML";
        var ct = ReadText(zip.GetEntry("[Content_Types].xml"));
        if (ct.Contains("macroEnabled", StringComparison.OrdinalIgnoreCase)) info.Format += ", makro etkin içerik türü";

        foreach (var e in zip.Entries)
        {
            var n = e.FullName;
            if (n.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
            {
                info.HasVba = true;
                var bytes = ReadBytes(e);
                if (bytes != null) ParseVbaProject(bytes, n, info);
            }
            else if (n.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
            {
                foreach (Match m in RelRx().Matches(ReadText(e)))
                {
                    var a = AttrRx().Matches(m.Value).ToDictionary(x => x.Groups[1].Value, x => x.Groups[2].Value, StringComparer.OrdinalIgnoreCase);
                    if (!a.TryGetValue("TargetMode", out var mode) || !mode.Equals("External", StringComparison.OrdinalIgnoreCase)) continue;
                    var type = a.GetValueOrDefault("Type", "");
                    type = type[(type.LastIndexOf('/') + 1)..];
                    info.ExternalRels.Add(new ExternalRel(n, type, System.Net.WebUtility.HtmlDecode(a.GetValueOrDefault("Target", ""))));
                }
            }
            else if (n.StartsWith("xl/macrosheets/", StringComparison.OrdinalIgnoreCase) || n.StartsWith("xl/intlmacrosheets/", StringComparison.OrdinalIgnoreCase))
            {
                info.HasXlm = true;
                info.XlmSheets.Add(n);
            }
            else if (n.Contains("/embeddings/", StringComparison.OrdinalIgnoreCase))
                info.Embedded.Add($"{n} ({AnalysisResult.FormatSize(e.Length)})");
            else if (n.Contains("/activeX/", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                info.ActiveX.Add(n);
            else if (n is "word/document.xml" or "word/footnotes.xml" or "word/endnotes.xml" or "word/header1.xml" or "word/footer1.xml"
                     || n.StartsWith("xl/externalLinks/", StringComparison.OrdinalIgnoreCase))
            {
                var x = ReadText(e);
                if (x.Contains("ddeLink", StringComparison.OrdinalIgnoreCase)) info.HasDde = true;
                foreach (Match m in Regex.Matches(x, @"<w:instrText[^>]*>([^<]*)</w:instrText>|w:instr=""([^""]*)"""))
                {
                    var instr = m.Groups[1].Success && m.Groups[1].Length > 0 ? m.Groups[1].Value : m.Groups[2].Value;
                    if (DdeRx().IsMatch(instr)) info.HasDde = true;
                }
                // Alan kodu birden çok instrText'e bölünebilir: birleştirerek de bak
                var joined = string.Concat(Regex.Matches(x, @"<w:instrText[^>]*>([^<]*)</w:instrText>").Select(mm => mm.Groups[1].Value));
                if (DdeRx().IsMatch(joined)) info.HasDde = true;
                res.ExtraTexts.Add(Regex.Replace(x.Length > 500_000 ? x[..500_000] : x, "<[^>]+>", " "));
            }
            else if (n == "xl/workbook.xml")
            {
                var x = ReadText(e);
                if (Regex.IsMatch(x, @"_xlnm\.Auto_Open|Auto_Open", RegexOptions.IgnoreCase)) { info.HasXlm = true; info.XlmSheets.Add("Auto_Open tanımlı ad"); }
            }
        }
        res.ExtraTexts.AddRange(info.ExternalRels.Select(r => r.Target));
        foreach (var r in info.ExternalRels)
            if (r.Type.Equals("attachedTemplate", StringComparison.OrdinalIgnoreCase) && IsRemote(r.Target)) info.TemplateInjection = true;
        Report(info, res);
        return info;
    }

    public static bool IsRemote(string target) =>
        target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
        || target.StartsWith(@"\\") || target.StartsWith("file://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("ftp://", StringComparison.OrdinalIgnoreCase);

    public static void ParseVbaProject(byte[] bytes, string label, OfficeInfo info)
    {
        try
        {
            var cfb = new Cfb(bytes);
            CollectVba(cfb, info);
        }
        catch (CfbException ex)
        {
            info.Errors.Add($"{label} OLE olarak ayrıştırılamadı: {ex.Message}");
            // Ayrıştırılamasa da ham baytlarda anahtar sözcük ara
            info.MacroHits.AddRange(Vba.Scan(Encoding.Latin1.GetString(bytes), label + " (ham)"));
        }
    }

    private static void CollectVba(Cfb cfb, OfficeInfo info)
    {
        var mods = Vba.ExtractModules(cfb, info.Errors);
        if (mods.Count > 0) info.HasVba = true;
        foreach (var m in mods)
        {
            info.Modules.Add(m);
            if (m.Source != null) info.MacroHits.AddRange(Vba.Scan(m.Source, m.Name));
        }
        if (mods.Count > 0 && mods.All(m => m.Source == null))
        {
            // Kaynak açılamadıysa (p-code yalnız / VBA stomping) akışlarda ham tarama
            foreach (var s in cfb.Streams.Where(s => s.Parent?.Name == "VBA"))
                info.MacroHits.AddRange(Vba.Scan(Encoding.Latin1.GetString(cfb.Read(s)), s.Name + " (ham)"));
        }
    }

    public static OfficeInfo AnalyzeOle(byte[] data, AnalysisResult res)
    {
        var info = new OfficeInfo();
        Cfb cfb;
        try { cfb = new Cfb(data); }
        catch (CfbException ex)
        {
            res.Add(Severity.Orta, "Office", "OLE yapısı bozuk", ex.Message);
            return info;
        }
        var paths = cfb.Entries.Where(e => e.Parent != null).Select(e => e.Path).ToList();
        bool Has(string p) => paths.Any(x => x.Equals(p, StringComparison.OrdinalIgnoreCase));
        info.Format = Has("WordDocument") ? "Word 97-2003 (.doc)" : Has("Workbook") || Has("Book") ? "Excel 97-2003 (.xls)"
            : Has("PowerPoint Document") ? "PowerPoint 97-2003 (.ppt)" : Has("EncryptedPackage") ? "Parola korumalı OOXML"
            : paths.Any(p => p.Contains("__substg1.0_")) ? "Outlook iletisi (.msg)" : "OLE bileşik dosya";

        if (Has("EncryptedPackage") || Has("EncryptionInfo")) info.Encrypted = true;
        if (cfb.Find("WordDocument") is { } wd)
        {
            var w = cfb.Read(wd);
            if (w.Length > 0x0C && (BinaryPrimitives.ReadUInt16LittleEndian(w.AsSpan(0x0A)) & 0x0100) != 0) info.Encrypted = true;
            var txt = Encoding.Latin1.GetString(w) + Encoding.Unicode.GetString(w, 0, w.Length & ~1);
            if (Regex.IsMatch(txt, @"\bDDEAUTO\b|\x13\s*DDE\b", RegexOptions.IgnoreCase)) info.HasDde = true;
            res.ExtraTexts.Add(Encoding.Unicode.GetString(w, 0, Math.Min(w.Length, 4_000_000) & ~1));
        }
        var wb = cfb.Find("Workbook") ?? cfb.Find("Book");
        if (wb != null) ScanBiff(cfb.Read(wb), info);

        CollectVba(cfb, info);
        foreach (var e in cfb.Entries.Where(e => e.Parent != null))
        {
            if (e.Name.Equals("Equation Native", StringComparison.OrdinalIgnoreCase)) info.Embedded.Add(e.Path + " (Denklem Düzenleyicisi 3.0)");
            else if (e.Name.Equals("\u0001Ole10Native", StringComparison.Ordinal)) info.Embedded.Add(e.Path + " (paketlenmiş dosya - Ole10Native)");
            else if (e.IsStorage && (e.Path.StartsWith("ObjectPool/") || e.Name.StartsWith("MBD"))) info.Embedded.Add(e.Path);
            if (e.IsStream && e.Name.Equals("\u0003OCXNAME", StringComparison.Ordinal)) info.ActiveX.Add(e.Path);
        }
        if (Has("Macros") || Has("_VBA_PROJECT_CUR")) info.HasVba = true;
        if (info.Format.StartsWith("PowerPoint") && !info.HasVba && cfb.Find("PowerPoint Document") is { } ppd)
        {
            // PPT'de VBA, PowerPoint Document akışında sıkıştırılmış ExOleObjStg kaydında saklanır; burada yalnızca iz aranır.
            var p = Encoding.Latin1.GetString(cfb.Read(ppd));
            if (p.Contains("_VBA_PROJECT") || p.Contains("Attribute VB_")) { info.HasVba = true; info.Errors.Add("PPT VBA projesi bulundu ancak modüller ayrıştırılmadı (sınırlama)."); }
        }

        var rep = Report(info, res);
        var t = new StructTable("OLE akışları", "Yol", "Tür", "Boyut");
        foreach (var e in cfb.Entries.Where(e => e.Parent != null).OrderBy(e => e.Path).Take(2000))
            t.Add(e.Path.Replace("\u0001", "\\x01").Replace("\u0005", "\\x05").Replace("\u0003", "\\x03"), e.IsStorage ? "Depo" : "Akış", e.IsStream ? e.Size.ToString("N0") : "");
        rep.Tables.Add(t);
        return info;
    }

    /// <summary>Excel BIFF8: BOUNDSHEET (makro sayfası, gizlilik), FILEPASS (şifreleme), yerleşik Auto_Open adı.</summary>
    public static void ScanBiff(byte[] wb, OfficeInfo info)
    {
        var p = 0;
        var guard = 0;
        while (p + 4 <= wb.Length && guard++ < 2_000_000)
        {
            var type = BinaryPrimitives.ReadUInt16LittleEndian(wb.AsSpan(p));
            var len = BinaryPrimitives.ReadUInt16LittleEndian(wb.AsSpan(p + 2));
            var body = p + 4;
            if (body + len > wb.Length) break;
            switch (type)
            {
                case 0x002F: info.Encrypted = true; break;
                case 0x0085 when len >= 8:
                {
                    var hidden = wb[body + 4] & 3;
                    var dt = wb[body + 5];
                    var cch = wb[body + 6];
                    var high = (wb[body + 7] & 1) != 0;
                    var nm = high ? Encoding.Unicode.GetString(wb, body + 8, Math.Min(cch * 2, len - 8)) : Encoding.Latin1.GetString(wb, body + 8, Math.Min(cch, len - 8));
                    if (dt == 1)
                    {
                        info.HasXlm = true;
                        info.XlmSheets.Add(nm + (hidden == 2 ? " (çok gizli)" : hidden == 1 ? " (gizli)" : ""));
                    }
                    break;
                }
                case 0x0018 when len >= 16:
                {
                    // LBL: 14 bayt sabit alan, ardından fHighByte + ad; yerleşik ad 0x01 = Auto_Open
                    var grbit = BinaryPrimitives.ReadUInt16LittleEndian(wb.AsSpan(body));
                    if ((grbit & 0x0020) != 0 && wb[body + 15] == 0x01)
                    {
                        info.HasXlm = true;
                        info.XlmSheets.Add("Auto_Open yerleşik adı");
                    }
                    break;
                }
            }
            p = body + len;
        }
    }

    private static StructReport Report(OfficeInfo info, AnalysisResult res)
    {
        var rep = new StructReport("Office");
        res.Reports.Add(rep);
        rep.Prop("Biçim", info.Format);
        rep.Prop("VBA makro", info.HasVba ? $"Var ({info.Modules.Count} modül)" : "Yok");
        rep.Prop("Excel 4.0 (XLM) makro", info.HasXlm ? "Var: " + string.Join(", ", info.XlmSheets) : "Yok");
        rep.Prop("DDE", info.HasDde ? "Var" : "Yok");
        rep.Prop("Şifreli", info.Encrypted ? "Evet" : "Hayır");
        rep.Prop("Gömülü nesne", info.Embedded.Count);
        rep.Prop("ActiveX", info.ActiveX.Count);
        foreach (var e in info.Errors) rep.Prop("Uyarı", e);

        if (info.Modules.Count > 0)
        {
            var t = new StructTable("VBA modülleri", "Modül", "Akış", "Kaynak boyutu");
            foreach (var m in info.Modules) t.Add(m.Name, m.StreamName, m.Source == null ? "açılamadı" : m.Source.Length.ToString("N0"));
            rep.Tables.Add(t);
            var src = string.Join("\n\n", info.Modules.Where(m => m.Source != null).Select(m => $"' ===== Modül: {m.Name} =====\n{m.Source}"));
            if (src.Length > 0)
            {
                rep.TextPreviewTitle = "Makro kaynağı (yalnızca metin; çalıştırılmaz)";
                rep.TextPreview = src.Length > 300_000 ? src[..300_000] + "\n… (kesildi)" : src;
                res.ExtraTexts.Add(src);
            }
        }
        if (info.MacroHits.Count > 0)
        {
            var t = new StructTable("Makro anahtar sözcükleri", "Önem", "Eşleşme", "Anlamı", "Modül");
            foreach (var h in info.MacroHits) t.Add(SeverityText.Of(h.Severity), h.Keyword, h.Meaning, h.Module);
            rep.Tables.Add(t);
        }
        if (info.ExternalRels.Count > 0)
        {
            var t = new StructTable("Harici ilişkiler", "Parça", "Tür", "Hedef");
            foreach (var r in info.ExternalRels) t.Add(r.Part, r.Type, r.Target);
            rep.Tables.Add(t);
        }
        if (info.Embedded.Count + info.ActiveX.Count > 0)
        {
            var t = new StructTable("Gömülü nesneler / ActiveX", "Yol");
            foreach (var e in info.Embedded.Concat(info.ActiveX)) t.Add(e);
            rep.Tables.Add(t);
        }

        if (info.HasVba)
        {
            var auto = info.MacroHits.Any(h => h.Severity == Severity.Yuksek && h.Meaning.Contains("otomatik", StringComparison.OrdinalIgnoreCase));
            res.Add(auto ? Severity.Yuksek : Severity.Orta, "Makro", auto ? "Otomatik çalışan VBA makrosu" : "VBA makrosu içeriyor",
                $"{info.Modules.Count} modül: {string.Join(", ", info.Modules.Select(m => m.Name).Take(15))}");
            var bad = info.MacroHits.Where(h => !h.Meaning.Contains("otomatik", StringComparison.OrdinalIgnoreCase)).GroupBy(h => h.Meaning).ToList();
            foreach (var g in bad.Where(g => g.First().Severity == Severity.Yuksek))
                res.Add(Severity.Yuksek, "Makro", "Makroda: " + g.Key, string.Join(", ", g.Select(h => $"{h.Keyword} [{h.Module}]").Distinct().Take(6)));
            var mid = bad.Where(g => g.First().Severity < Severity.Yuksek).ToList();
            if (mid.Count > 0)
                res.Add(mid.Count >= 3 ? Severity.Orta : Severity.Dusuk, "Makro", "Makroda şüpheli yapılar: " + string.Join(", ", mid.Select(g => g.Key)));
            if (info.Modules.Count > 0 && info.Modules.All(m => m.Source == null))
                res.Add(Severity.Orta, "Makro", "Makro kaynağı açılamadı", "Kaynak kodu silinmiş/bozulmuş olabilir (VBA stomping); yalnızca p-code çalışır.");
        }
        if (info.HasXlm)
            res.Add(Severity.Yuksek, "Makro", "Excel 4.0 (XLM) makro sayfası", "Eski XLM makroları sık kullanılan bir zararlı vektörüdür: " + string.Join(", ", info.XlmSheets));
        if (info.TemplateInjection)
            res.Add(Severity.Yuksek, "Office", "Uzak şablon enjeksiyonu (attachedTemplate)",
                "Belge açılırken uzak adresten şablon (makro içerebilir) indirir: " + string.Join(", ", info.ExternalRels.Where(r => r.Type == "attachedTemplate").Select(r => Defang.DefangUrl(r.Target))));
        foreach (var r in info.ExternalRels.Where(r => !r.Type.Equals("attachedTemplate", StringComparison.OrdinalIgnoreCase)))
        {
            var (sev, why) = r.Type.ToLowerInvariant() switch
            {
                "oleobject" => (Severity.Yuksek, "Harici OLE nesnesi (uzaktan yükleme; ör. Follina/CVE-2022-30190 tarzı)"),
                "frame" or "subdocument" => (Severity.Orta, "Harici çerçeve/alt belge yüklemesi"),
                "image" => (Severity.Dusuk, "Uzak resim (izleme veya NTLM kimlik bilgisi sızıntısı)"),
                "hyperlink" => (Severity.Bilgi, "Köprü"),
                _ => (Severity.Dusuk, "Harici ilişki"),
            };
            if (r.Type.Equals("oleObject", StringComparison.OrdinalIgnoreCase) && r.Target.StartsWith("mhtml:", StringComparison.OrdinalIgnoreCase)) sev = Severity.Yuksek;
            res.Add(sev, "Office", $"{why}: {r.Type}", Defang.DefangUrl(r.Target));
        }
        if (info.HasDde) res.Add(Severity.Yuksek, "Office", "DDE alanı", "DDE/DDEAUTO alanları makro olmadan komut çalıştırmak için kullanılır.");
        if (info.Embedded.Any(e => e.Contains("Denklem")))
            res.Add(Severity.Yuksek, "Office", "Denklem Düzenleyicisi nesnesi", "Equation Editor 3.0 (CVE-2017-11882 / CVE-2018-0802) istismarlarında kullanılır.");
        else if (info.Embedded.Count > 0)
            res.Add(Severity.Orta, "Office", $"{info.Embedded.Count} gömülü nesne", string.Join(", ", info.Embedded.Take(8)));
        if (info.ActiveX.Count > 0) res.Add(Severity.Orta, "Office", $"{info.ActiveX.Count} ActiveX denetimi", "ActiveX denetimleri olaylarla kod tetikleyebilir.");
        if (info.Encrypted)
            res.Add(Severity.Orta, "Office", "Belge parola korumalı / şifreli", "İçerik (makrolar dahil) statik olarak incelenemez; zararlılar taramadan kaçmak için parolayı e-posta metninde verir.");
        return rep;
    }

    private static byte[]? ReadBytes(ZipArchiveEntry e)
    {
        if (e.Length > MaxPartSize || e.IsEncrypted) return null;
        try
        {
            using var s = e.Open();
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            return ms.ToArray();
        }
        catch (Exception ex) when (ex is InvalidDataException or NotSupportedException or IOException)
        {
            return null;
        }
    }

    public static string ReadText(ZipArchiveEntry? e)
    {
        if (e == null) return "";
        var b = ReadBytes(e);
        return b == null ? "" : Encoding.UTF8.GetString(b);
    }
}
