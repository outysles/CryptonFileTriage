using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.FileTriage.Pdf;

public sealed class PdfInfo
{
    public string Version { get; set; } = "";
    public int HeaderOffset { get; set; }
    public int Objects { get; set; }
    public int Streams { get; set; }
    public int EofMarkers { get; set; }
    public int FlateStreams { get; set; }
    public int DecodedStreams { get; set; }
    public int FailedStreams { get; set; }
    public bool Encrypted => Count("/Encrypt") > 0;
    /// <summary>Anahtar sözcük → (ham metindeki sayı, açılmış akışlardaki sayı).</summary>
    public Dictionary<string, (int raw, int inStreams)> Keywords { get; } = new();
    public List<string> Urls { get; } = new();
    public List<string> Launch { get; } = new();
    public int Count(string k) => Keywords.TryGetValue(k, out var v) ? v.raw + v.inStreams : 0;
}

/// <summary>PDF'i oluşturmadan (render etmeden) yapı ve anahtar sözcük düzeyinde inceler.</summary>
public static partial class PdfAnalyzer
{
    public const long MaxDecodedTotal = 32L * 1024 * 1024;

    public static readonly (string key, Severity sev, string why)[] Keys =
    {
        ("/JavaScript", Severity.Yuksek, "Belge JavaScript içeriyor; PDF okuyucu açılışta kod çalıştırabilir."),
        ("/JS", Severity.Yuksek, "JavaScript eylemi."),
        ("/OpenAction", Severity.Orta, "Belge açıldığında otomatik eylem."),
        ("/AA", Severity.Orta, "Ek (otomatik) eylemler: sayfa/alan olaylarında tetiklenir."),
        ("/Launch", Severity.Yuksek, "Harici program/dosya başlatma eylemi."),
        ("/EmbeddedFile", Severity.Orta, "Gömülü dosya içeriyor."),
        ("/RichMedia", Severity.Orta, "Flash/zengin medya (eski istismar vektörü)."),
        ("/XFA", Severity.Orta, "XFA formu (istismarlarda kullanılan karmaşık form motoru)."),
        ("/AcroForm", Severity.Dusuk, "Etkileşimli form."),
        ("/GoToR", Severity.Dusuk, "Uzak belgeye geçiş (NTLM sızıntısı için kullanılabilir)."),
        ("/GoToE", Severity.Dusuk, "Gömülü belgeye geçiş."),
        ("/SubmitForm", Severity.Dusuk, "Form verisini uzak adrese gönderme."),
        ("/ImportData", Severity.Dusuk, "Harici veri içe aktarma."),
        ("/URI", Severity.Bilgi, "Bağlantı (URL) eylemi."),
        ("/Encrypt", Severity.Dusuk, "Belge şifreli; içerik statik olarak tam incelenemez."),
        ("/ObjStm", Severity.Bilgi, "Nesne akışları (nesneler sıkıştırılmış akış içinde saklanır)."),
        ("/JBIG2Decode", Severity.Dusuk, "JBIG2 filtresi (geçmişte istismar edilmiş)."),
    };

    [GeneratedRegex(@"/[A-Za-z0-9#]+")]
    private static partial Regex NameRx();
    [GeneratedRegex(@"/URI\s*\(([^)]{1,2000})\)")]
    private static partial Regex UriRx();
    [GeneratedRegex(@"/F\s*\(([^)]{1,500})\)")]
    private static partial Regex FileSpecRx();
    [GeneratedRegex(@"%PDF-(\d\.\d)")]
    private static partial Regex VersionRx();

    /// <summary>Ad nesnelerindeki #xx kaçışlarını çözer (/J#61vaScript → /JavaScript).</summary>
    public static string NormalizeNames(string text) => NameRx().Replace(text, m =>
    {
        var v = m.Value;
        if (!v.Contains('#')) return v;
        return Regex.Replace(v, "#([0-9A-Fa-f]{2})", h => ((char)Convert.ToByte(h.Groups[1].Value, 16)).ToString());
    });

    public static PdfInfo Analyze(byte[] data, AnalysisResult res)
    {
        var info = Scan(data, out var decodedTexts);
        var rep = new StructReport("PDF");
        res.Reports.Add(rep);
        rep.Prop("Sürüm", info.Version);
        if (info.HeaderOffset > 0) rep.Prop("Başlık ofseti", info.HeaderOffset + " (dosya başında değil)");
        rep.Prop("Nesne sayısı", info.Objects);
        rep.Prop("Akış sayısı", $"{info.Streams} (FlateDecode: {info.FlateStreams}, açılan: {info.DecodedStreams}, açılamayan: {info.FailedStreams})");
        rep.Prop("%%EOF işaretçisi", info.EofMarkers + (info.EofMarkers > 1 ? " (artımlı güncelleme)" : ""));
        rep.Prop("Şifreli", info.Encrypted ? "Evet" : "Hayır");
        var t = new StructTable("Riskli anahtar sözcükler", "Anahtar", "Ham metinde", "Açılan akışlarda", "Açıklama");
        foreach (var (key, _, why) in Keys)
            if (info.Keywords.TryGetValue(key, out var c) && c.raw + c.inStreams > 0) t.Add(key, c.raw, c.inStreams, why);
        rep.Tables.Add(t);
        if (info.Urls.Count > 0)
        {
            var u = new StructTable("Bağlantılar (/URI)", "URL");
            foreach (var x in info.Urls) u.Add(x);
            rep.Tables.Add(u);
        }

        if (info.HeaderOffset > 0)
            res.Add(Severity.Dusuk, "PDF", $"%PDF başlığı {info.HeaderOffset}. baytta", "Başlıktan önce veri bulunması polyglot/kaçınma tekniği olabilir.");
        foreach (var (key, sev, why) in Keys)
        {
            var n = info.Count(key);
            if (n == 0 || sev == Severity.Bilgi) continue;
            var hidden = info.Keywords[key].inStreams > 0 && info.Keywords[key].raw == 0 ? " (yalnızca sıkıştırılmış akışlarda — gizlenmiş)" : "";
            res.Add(sev, "PDF", $"{key} × {n}{hidden}", why);
        }
        if ((info.Count("/JavaScript") + info.Count("/JS")) > 0 && (info.Count("/OpenAction") + info.Count("/AA")) > 0)
            res.Add(Severity.Yuksek, "PDF", "Otomatik eylem + JavaScript birlikte", "Belge açılır açılmaz betik çalıştırmak için kullanılan klasik zararlı PDF deseni.");
        foreach (var l in info.Launch)
            res.Add(Severity.Yuksek, "PDF", "Launch hedefi: " + l);
        if (info.EofMarkers > 1)
            res.Add(Severity.Bilgi, "PDF", $"Artımlı güncelleme: {info.EofMarkers} adet %%EOF", "Belge sonradan değiştirilmiş; imzalı PDF'lerde içerik değiştirme saldırısında da görülür.");
        if (info.FailedStreams > 0)
            res.Add(Severity.Dusuk, "PDF", $"{info.FailedStreams} sıkıştırılmış akış açılamadı", "Bozuk veya kasıtlı olarak hatalı akışlar içerik gizleyebilir.");
        if (info.Urls.Count > 0)
            res.Add(Severity.Bilgi, "PDF", $"{info.Urls.Count} bağlantı (/URI)", string.Join(", ", info.Urls.Take(5).Select(Defang.DefangUrl)));
        res.ExtraTexts.AddRange(decodedTexts);
        res.ExtraTexts.AddRange(info.Urls);
        return info;
    }

    public static PdfInfo Scan(byte[] data, out List<string> decodedTexts)
    {
        var info = new PdfInfo();
        decodedTexts = new();
        var text = Encoding.Latin1.GetString(data);
        var hdr = text.IndexOf("%PDF-", StringComparison.Ordinal);
        info.HeaderOffset = Math.Max(hdr, 0);
        var vm = VersionRx().Match(text, Math.Max(hdr, 0));
        info.Version = vm.Success ? vm.Groups[1].Value : "?";
        info.Objects = Regex.Matches(text, @"\d+\s+\d+\s+obj\b").Count;
        info.EofMarkers = Regex.Matches(text, "%%EOF").Count;

        var norm = NormalizeNames(text);
        CountKeys(norm, info, inStreams: false);
        CollectUris(norm, info);

        long total = 0;
        var pos = 0;
        while (true)
        {
            var s = text.IndexOf("stream", pos, StringComparison.Ordinal);
            if (s < 0) break;
            if (s >= 3 && text.AsSpan(s - 3, 3).SequenceEqual("end")) { pos = s + 6; continue; }
            var dataStart = s + 6;
            if (dataStart < text.Length && text[dataStart] == '\r') dataStart++;
            if (dataStart < text.Length && text[dataStart] == '\n') dataStart++;
            var e = text.IndexOf("endstream", dataStart, StringComparison.Ordinal);
            if (e < 0) break;
            info.Streams++;
            var dictStart = text.LastIndexOf("obj", s, Math.Min(s, 2000), StringComparison.Ordinal);
            var dict = dictStart >= 0 ? NormalizeNames(text[dictStart..s]) : "";
            if (dict.Contains("/FlateDecode") || dict.Contains("/Fl ") || dict.Contains("/Fl/") || dict.Contains("/Fl]"))
            {
                info.FlateStreams++;
                if (total < MaxDecodedTotal)
                {
                    var dec = Inflate(data.AsSpan(dataStart, e - dataStart), (int)Math.Min(8 * 1024 * 1024, MaxDecodedTotal - total));
                    if (dec == null) info.FailedStreams++;
                    else
                    {
                        info.DecodedStreams++;
                        total += dec.Length;
                        var dt = NormalizeNames(Encoding.Latin1.GetString(dec));
                        CountKeys(dt, info, inStreams: true);
                        CollectUris(dt, info);
                        if (dt.Contains("/JS") || dt.Contains("/JavaScript") || dt.Contains("http"))
                            decodedTexts.Add(dt.Length > 200_000 ? dt[..200_000] : dt);
                    }
                }
            }
            pos = e + 9;
        }
        return info;
    }

    private static void CountKeys(string text, PdfInfo info, bool inStreams)
    {
        foreach (var (key, _, _) in Keys)
        {
            // /JS sözcüğünü /JavaScript içinde saymamak için sınır denetimi
            var n = Regex.Matches(text, Regex.Escape(key) + @"(?![A-Za-z0-9])").Count;
            if (n == 0) continue;
            info.Keywords.TryGetValue(key, out var c);
            info.Keywords[key] = inStreams ? (c.raw, c.inStreams + n) : (c.raw + n, c.inStreams);
        }
    }

    private static void CollectUris(string text, PdfInfo info)
    {
        foreach (Match m in UriRx().Matches(text))
        {
            var u = m.Groups[1].Value.Trim();
            if (!info.Urls.Contains(u) && info.Urls.Count < 500) info.Urls.Add(u);
        }
        var li = text.IndexOf("/Launch", StringComparison.Ordinal);
        while (li >= 0 && info.Launch.Count < 20)
        {
            var seg = text.Substring(li, Math.Min(600, text.Length - li));
            var f = FileSpecRx().Match(seg);
            if (f.Success && !info.Launch.Contains(f.Groups[1].Value)) info.Launch.Add(f.Groups[1].Value);
            li = text.IndexOf("/Launch", li + 7, StringComparison.Ordinal);
        }
    }

    /// <summary>zlib (FlateDecode) akışını bellekte açar; sınır aşılırsa kesilir. Başarısızsa null.</summary>
    public static byte[]? Inflate(ReadOnlySpan<byte> src, int max)
    {
        try
        {
            using var ms = new MemoryStream(src.ToArray());
            using var z = new ZLibStream(ms, CompressionMode.Decompress);
            using var outMs = new MemoryStream();
            var buf = new byte[16384];
            int n;
            while ((n = z.Read(buf, 0, buf.Length)) > 0)
            {
                outMs.Write(buf, 0, n);
                if (outMs.Length >= max) break;
            }
            return outMs.ToArray();
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }
}
