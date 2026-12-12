using System.IO.Compression;
using System.Security.Cryptography;
using Crypton.FileTriage.Containers;
using Crypton.FileTriage.Office;
using Crypton.FileTriage.Pdf;
using Crypton.FileTriage.Pe;

namespace Crypton.FileTriage;

public sealed class FileTooLargeException(long size) : Exception($"Dosya çok büyük ({AnalysisResult.FormatSize(size)}). Sınır: {AnalysisResult.FormatSize(FileAnalyzer.MaxSize)}.");

/// <summary>
/// Dosyayı yalnızca bayt olarak okur ve statik inceler. Dosya hiçbir koşulda çalıştırılmaz, açılmaz, render edilmez
/// ve diske çıkarılmaz; Assembly.Load / LoadLibrary / Process.Start kullanılmaz.
/// </summary>
public sealed class FileAnalyzer(ISignatureVerifier? verifier = null)
{
    public const long MaxSize = 100L * 1024 * 1024;

    public AnalysisResult AnalyzeFile(string path)
    {
        var fi = new FileInfo(path);
        if (fi.Length > MaxSize) throw new FileTooLargeException(fi.Length);
        byte[] data;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            data = new byte[fs.Length];
            fs.ReadExactly(data);
        }
        return Analyze(data, fi.Name, path);
    }

    public AnalysisResult Analyze(byte[] data, string fileName, string? path = null)
    {
        if (data.LongLength > MaxSize) throw new FileTooLargeException(data.LongLength);
        var ext = FileType.Ext(fileName);
        var res = new AnalysisResult
        {
            FileName = fileName,
            FilePath = path,
            Size = data.LongLength,
            ClaimedExtension = ext,
            Sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(),
            Sha1 = Convert.ToHexString(SHA1.HashData(data)).ToLowerInvariant(),
            Md5 = Convert.ToHexString(MD5.HashData(data)).ToLowerInvariant(),
            Entropy = Entropy.Shannon(data),
        };
        var kind = FileType.Detect(data, ext);
        ZipArchive? zip = null;
        try
        {
            if (kind == FileKind.Zip)
            {
                try
                {
                    zip = new ZipArchive(new MemoryStream(data, false), ZipArchiveMode.Read);
                    if (OfficeAnalyzer.IsOoxml(zip)) kind = FileKind.Ooxml;
                }
                catch (InvalidDataException ex)
                {
                    res.Add(Severity.Orta, "Arşiv", "ZIP yapısı bozuk", ex.Message);
                }
            }
            res.Kind = kind;
            res.KindDescription = FileType.Describe(kind);

            // Genel kontroller
            res.Findings.AddRange(FileType.NameChecks(fileName));
            var expected = FileType.Expected(ext);
            if (data.Length == 0) res.Add(Severity.Bilgi, "Dosya", "Dosya boş");
            else if (expected.Length > 0 && !expected.Contains(kind))
            {
                var sev = kind is FileKind.Pe or FileKind.Lnk or FileKind.Script || (kind == FileKind.Html && ext is not ("txt" or "xml")) ? Severity.Yuksek : Severity.Orta;
                res.Add(sev, "Dosya", $"Uzantı (.{ext}) ile gerçek tür uyuşmuyor: {FileType.Describe(kind)}",
                    "Dosya imzası (sihirli baytlar) uzantının beklediği türle eşleşmiyor; tür gizleme girişimi olabilir.");
            }
            else if (ext.Length == 0) res.Add(Severity.Dusuk, "Dosya", "Dosyanın uzantısı yok");
            if (kind is FileKind.Pe && !FileType.ExecutableExts.Contains(ext) && expected.Length == 0)
                res.Add(Severity.Orta, "Dosya", $"Çalıştırılabilir içerik, alışılmadık uzantı (.{ext})");
            // PE için entropi bölüm düzeyinde değerlendirilir
            if (res.Entropy >= Entropy.High && kind is not (FileKind.Pe or FileKind.Zip or FileKind.Ooxml or FileKind.Rar or FileKind.SevenZip or FileKind.Gzip
                    or FileKind.Cab or FileKind.Png or FileKind.Jpeg or FileKind.Gif or FileKind.Pdf))
                res.Add(kind is FileKind.Pe or FileKind.Unknown ? Severity.Orta : Severity.Dusuk, "Dosya", $"Yüksek entropi ({res.Entropy:0.00} bit/bayt)",
                    "Veri sıkıştırılmış veya şifrelenmiş; gerçek içerik statik incelemede görünmeyebilir.");

            switch (kind)
            {
                case FileKind.Pe:
                    res.Pe = PeAnalyzer.Analyze(data, res, verifier, path);
                    break;
                case FileKind.Pdf:
                    PdfAnalyzer.Analyze(data, res);
                    break;
                case FileKind.Ooxml:
                    OfficeAnalyzer.AnalyzeOoxml(zip!, res);
                    ArchiveAnalyzer.AnalyzeZip(zip!, res);
                    res.Findings.RemoveAll(f => f.Category == "Arşiv" && f.Title.Contains("riskli"));
                    break;
                case FileKind.Zip when zip != null:
                    ArchiveAnalyzer.AnalyzeZip(zip, res);
                    break;
                case FileKind.Ole:
                    OfficeAnalyzer.AnalyzeOle(data, res);
                    break;
                case FileKind.Rtf:
                    RtfAnalyzer.Analyze(data, res);
                    break;
                case FileKind.Lnk:
                    LnkAnalyzer.Analyze(data, res);
                    break;
                case FileKind.Iso:
                    ArchiveAnalyzer.AnalyzeIso(data, res);
                    break;
                case FileKind.DiskImage:
                    res.Add(Severity.Orta, "Disk imajı", "Disk imajı (IMG/VHD)", "İçerik listelenmedi (FAT/NTFS ayrıştırma yok). Bağlanan imajdaki dosyalar Mark-of-the-Web almaz.");
                    break;
                case FileKind.Script:
                case FileKind.Html when ext is "hta":
                    ScriptAnalyzer.Analyze(data, ext, res);
                    break;
                case FileKind.Html:
                case FileKind.Text:
                    if (FileType.ScriptExts.Contains(ext) || ext is "html" or "htm" or "svg")
                        ScriptAnalyzer.Analyze(data, ext, res);
                    else
                        res.Findings.AddRange(ScriptAnalyzer.Indicators(ScriptAnalyzer.Decode(data)).Where(f => f.Severity >= Severity.Orta));
                    break;
                case FileKind.Rar or FileKind.SevenZip or FileKind.Gzip or FileKind.Cab:
                    res.Add(Severity.Dusuk, "Arşiv", FileType.Describe(kind) + ": içerik listelenmedi", "Bu sürüm yalnızca ZIP ve ISO içeriğini listeler.");
                    break;
                case FileKind.Elf or FileKind.MachO:
                    res.Add(Severity.Orta, "Dosya", FileType.Describe(kind), "Windows dışı çalıştırılabilir; ayrıntılı ayrıştırma yapılmadı.");
                    break;
            }
        }
        finally
        {
            zip?.Dispose();
        }

        res.Strings = StringExtractor.Extract(data);
        var texts = res.Strings.Select(s => s.Text).Concat(res.ExtraTexts);
        var iocs = new List<Ioc>
        {
            new(IocType.Sha256, res.Sha256, "Dosya"),
            new(IocType.Sha1, res.Sha1, "Dosya"),
            new(IocType.Md5, res.Md5, "Dosya"),
        };
        iocs.AddRange(StringExtractor.Iocs(texts, "Dizeler"));
        iocs.RemoveAll(i => i.Type == IocType.Domain && IsNoiseDomain(i.Value));
        iocs.RemoveAll(i => i.Type == IocType.Url && IsNoiseUrl(i.Value));
        res.Iocs = iocs;
        if (kind != FileKind.Pe && kind != FileKind.Pdf)
        {
            var urls = iocs.Count(i => i.Type == IocType.Url);
            if (urls > 0 && kind is FileKind.Lnk or FileKind.Script or FileKind.Ole or FileKind.Ooxml)
                res.Add(Severity.Bilgi, "IOC", $"{urls} URL bulundu", string.Join(", ", iocs.Where(i => i.Type == IocType.Url).Take(5).Select(i => i.Defanged)));
        }
        var publicIps = iocs.Where(i => i.Type == IocType.Ip && !StringExtractor.IsPrivateIp(i.Value)).ToList();
        if (kind is FileKind.Script or FileKind.Lnk && publicIps.Count > 0)
            res.Add(Severity.Dusuk, "IOC", "Doğrudan IP adresine başvuru", string.Join(", ", publicIps.Take(5).Select(i => i.Defanged)));
        Verdicts.Apply(res);
        return res;
    }

    // Belge biçimlerinin kendi ad alanları ve imza zinciri adresleri IOC değildir.
    private static readonly string[] NoiseDomains =
    {
        "schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "purl.org", "ns.adobe.com", "www.digicert.com", "crl.microsoft.com",
        "www.microsoft.com", "ocsp.digicert.com", "crl3.digicert.com", "crl4.digicert.com", "cacerts.digicert.com", "ocsp.verisign.com", "ocsp.sectigo.com",
        "crl.sectigo.com", "crt.sectigo.com", "go.microsoft.com", "schemas.xmlsoap.org", "ocsp.globalsign.com", "crl.globalsign.com", "secure.globalsign.com",
    };

    private static bool IsNoiseDomain(string d) => NoiseDomains.Contains(d, StringComparer.OrdinalIgnoreCase);
    private static bool IsNoiseUrl(string u) => Uri.TryCreate(u, UriKind.Absolute, out var x) && IsNoiseDomain(x.Host);
}

public static class Verdicts
{
    public const string NoIndicator = "Statik incelemede risk göstergesi bulunamadı; bu, dosyanın zararsız olduğu anlamına gelmez. Dinamik analiz için sandbox gerekir.";

    public static void Apply(AnalysisResult res)
    {
        var score = res.Findings.Sum(f => f.Weight);
        res.Score = Math.Min(score, 100);
        // En yüksek bulgu önemi alt sınırdır; çok sayıda düşük bulgu birikerek kararı yükseltebilir.
        var max = res.Findings.Count == 0 ? Severity.Bilgi : res.Findings.Max(f => f.Severity);
        var orta = res.Findings.Count(f => f.Severity == Severity.Orta);
        res.Verdict = max == Severity.Yuksek || orta >= 4 ? Verdict.Yuksek
            : max == Severity.Orta || score >= 25 ? Verdict.Orta
            : max == Severity.Dusuk ? Verdict.Dusuk : Verdict.Bilgi;

        var executable = res.Kind is FileKind.Pe or FileKind.Script or FileKind.Lnk || FileType.RiskyExts.Contains(res.ClaimedExtension);
        var trustedSigned = res.Signature?.State == SignatureState.Gecerli;
        res.Recommendation = res.Verdict switch
        {
            Verdict.Yuksek => "Açma",
            Verdict.Orta => "Sandbox'ta aç",
            _ when executable && !trustedSigned => "Sandbox'ta aç",
            _ => "Açılabilir",
        };
        var top = res.Findings.Where(f => f.Severity >= Severity.Orta).OrderByDescending(f => f.Severity).Take(3).Select(f => f.Title).ToList();
        res.Summary = res.Verdict switch
        {
            Verdict.Yuksek => "Yüksek risk göstergeleri bulundu: " + string.Join("; ", top) + ". Dosyayı açmayın; güvenlik ekibine iletin.",
            Verdict.Orta => "Şüpheli özellikler bulundu: " + string.Join("; ", top) + ". Yalnızca yalıtılmış bir ortamda (sandbox / sanal makine) açın.",
            Verdict.Dusuk => "Belirgin bir zararlı göstergesi yok, ancak düşük önemli dikkat noktaları var. " + NoIndicatorShort(executable, trustedSigned),
            _ => NoIndicator + (executable && !trustedSigned ? " Çalıştırılabilir dosyaları güvenilir kaynaktan gelmiyorsa sandbox'ta deneyin." : ""),
        };
    }

    private static string NoIndicatorShort(bool exec, bool signed) =>
        "Statik inceleme zararsızlığı kanıtlamaz; dinamik analiz için sandbox gerekir." + (exec && !signed ? " Çalıştırılabilir ve imzasız olduğundan sandbox önerilir." : "");
}
