using System.IO.Compression;
using System.Net;
using System.Text;
using Crypton.FileTriage.Containers;
using Crypton.FileTriage.Office;
using Crypton.FileTriage.Pdf;
using Crypton.FileTriage.Pe;
using Crypton.FileTriage.Reputation;

namespace Crypton.FileTriage.Tests;

public class PeTests
{
    [Fact]
    public void MiniPe_HeadersSectionsImports()
    {
        var info = PeAnalyzer.Parse(Samples.MiniPe(overlay: 300));
        Assert.Equal("x86 (i386)", info.Machine);
        Assert.False(info.Is64);
        Assert.False(info.IsDotNet);
        Assert.Equal("Windows GUI", info.Subsystem);
        Assert.Equal(2, info.Sections.Count);
        Assert.True(info.Sections[0].Rwx);
        Assert.Equal(".text", info.EntryPointSection);
        Assert.Contains(info.Imports, i => i.Dll == "kernel32.dll" && i.Function == "WriteProcessMemory");
        Assert.Equal(3, info.Imports.Count);
        Assert.Equal(300, info.OverlaySize);
        Assert.False(info.HasCertificateTable);
    }

    [Fact]
    public void MiniPe_InjectionImportsGiveHighVerdict()
    {
        var r = new FileAnalyzer().Analyze(Samples.MiniPe(), "araç.exe");
        Assert.Equal(FileKind.Pe, r.Kind);
        Assert.Contains(r.Findings, f => f.Severity == Severity.Yuksek && f.Title.Contains("enjeksiyonu"));
        Assert.Contains(r.Findings, f => f.Title.Contains("Yazılabilir + çalıştırılabilir"));
        Assert.Contains(r.Findings, f => f.Title.Contains("imzalanmamış"));
        Assert.Equal(Verdict.Yuksek, r.Verdict);
        Assert.Equal("Açma", r.Recommendation);
        Assert.Contains(r.Reports, x => x.Kind == "PE" && x.Tables.Any(t => t.Title == "İçe aktarımlar" && t.Rows.Count == 3));
    }

    [Fact]
    public void BenignImports_NoInjectionFinding()
    {
        var r = new FileAnalyzer().Analyze(Samples.MiniPe(new[] { "GetTickCount", "ExitProcess" }), "x.exe");
        Assert.DoesNotContain(r.Findings, f => f.Category == "İçe aktarım" && f.Severity == Severity.Yuksek);
    }

    [Fact]
    public void ManagedAssembly_DetectedAsDotNetWithoutLoading()
    {
        var path = typeof(FileAnalyzer).Assembly.Location;
        var info = PeAnalyzer.Parse(File.ReadAllBytes(path));
        Assert.True(info.IsDotNet);
        Assert.Equal("Crypton.FileTriage.Core", info.DotNetAssemblyName);
    }

    [Fact]
    public void TruncatedPe_ReportsCorruptInsteadOfThrowing()
    {
        var r = new FileAnalyzer().Analyze(Samples.MiniPe()[..0x100], "kırık.exe");
        Assert.Contains(r.Findings, f => f.Title.Contains("bozuk"));
    }
}

public class PdfTests
{
    [Fact]
    public void JavaScriptAndOpenAction_Flagged()
    {
        var r = new FileAnalyzer().Analyze(Samples.PdfWithJs(), "fatura.pdf");
        Assert.Equal(FileKind.Pdf, r.Kind);
        var info = PdfAnalyzer.Scan(Samples.PdfWithJs(), out _);
        Assert.Equal(1, info.Count("/JavaScript"));
        Assert.Equal(1, info.Count("/JS"));
        Assert.Equal(1, info.Count("/OpenAction"));
        Assert.Contains("http://example.invalid/landing", info.Urls);
        Assert.Contains(r.Findings, f => f.Title.Contains("Otomatik eylem + JavaScript"));
        Assert.Equal(Verdict.Yuksek, r.Verdict);
        Assert.Contains(r.Iocs, i => i.Type == IocType.Url && i.Value == "http://example.invalid/landing");
    }

    [Fact]
    public void JavaScriptHiddenInFlateStream_Found()
    {
        var info = PdfAnalyzer.Scan(Samples.PdfWithHiddenJs(), out _);
        Assert.Equal(1, info.DecodedStreams);
        Assert.Equal(0, info.Keywords.GetValueOrDefault("/JavaScript").raw);
        Assert.Equal(1, info.Keywords["/JavaScript"].inStreams);
    }

    [Fact]
    public void HexEscapedName_Normalized()
    {
        var info = PdfAnalyzer.Scan(Samples.Pdf("1 0 obj << /S /J#61vaScript /JS (x) >> endobj"), out _);
        Assert.Equal(1, info.Count("/JavaScript"));
    }

    [Fact]
    public void PlainPdf_NoRiskIndicators()
    {
        var r = new FileAnalyzer().Analyze(Samples.Pdf("1 0 obj << /Type /Catalog >> endobj"), "not.pdf");
        Assert.Equal(Verdict.Bilgi, r.Verdict);
        Assert.Equal("Açılabilir", r.Recommendation);
    }
}

public class OfficeTests
{
    [Fact]
    public void VbaDecompress_SpecExample()
    {
        // MS-OVBA 3.2.3 örneği
        var comp = Convert.FromHexString("012FB000236161616263646582660070616768696A01380861 6B6C00306D6E6F70067102700410727374757610777879 7A003C".Replace(" ", ""));
        Assert.Equal("#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa", Encoding.ASCII.GetString(Vba.Decompress(comp)));
    }

    [Fact]
    public void Cfb_ReadsSyntheticVbaProject()
    {
        var cfb = new Cfb(Samples.VbaProject());
        Assert.NotNull(cfb.Find("VBA/dir"));
        var errors = new List<string>();
        var mods = Vba.ExtractModules(cfb, errors);
        Assert.Empty(errors);
        var m = Assert.Single(mods);
        Assert.Equal("Module1", m.Name);
        Assert.Contains("Sub AutoOpen()", m.Source);
    }

    [Fact]
    public void Docm_MacroDetectedWithAutoOpenAndShell()
    {
        var r = new FileAnalyzer().Analyze(Samples.Docm(Samples.VbaProject()), "teklif.docm");
        Assert.Equal(FileKind.Ooxml, r.Kind);
        Assert.Contains(r.Findings, f => f.Title == "Otomatik çalışan VBA makrosu");
        Assert.Contains(r.Findings, f => f.Title.Contains("Program/komut çalıştırma"));
        Assert.Contains(r.Findings, f => f.Title.Contains("PowerShell"));
        Assert.Equal(Verdict.Yuksek, r.Verdict);
        var office = Assert.Single(r.Reports, x => x.Kind == "Office");
        Assert.Contains("AutoOpen", office.TextPreview);
        Assert.Contains(r.Iocs, i => i.Value == "http://example.invalid/x");
    }

    [Fact]
    public void Docx_FakeVbaProjectBin_StillFlagsMacroPresence()
    {
        var r = new FileAnalyzer().Analyze(Samples.Docm(Encoding.ASCII.GetBytes("not an ole file at all")), "rapor.docx");
        Assert.Contains(r.Findings, f => f.Category == "Makro" && f.Title.Contains("VBA makrosu"));
        Assert.True(r.Verdict >= Verdict.Orta);
    }

    [Fact]
    public void Docx_RemoteAttachedTemplate_IsTemplateInjection()
    {
        var r = new FileAnalyzer().Analyze(Samples.DocxTemplateInjection(), "cv.docx");
        Assert.Contains(r.Findings, f => f.Severity == Severity.Yuksek && f.Title.Contains("şablon enjeksiyonu"));
        Assert.Contains(r.Iocs, i => i.Type == IocType.Domain && i.Value == "template.example.invalid");
    }

    [Fact]
    public void Docx_SplitDdeField_Detected()
    {
        var r = new FileAnalyzer().Analyze(Samples.DocxDde(), "dde.docx");
        Assert.Contains(r.Findings, f => f.Title == "DDE alanı");
    }

    [Fact]
    public void LegacyDoc_MacrosStorageParsed()
    {
        var doc = Samples.Cfb(
            new Samples.Node("WordDocument", new byte[64]),
            new Samples.Node("Macros", null,
                new Samples.Node("VBA", null,
                    new Samples.Node("dir", Samples.VbaDir("ThisDocument")),
                    new Samples.Node("ThisDocument", Samples.VbaCompress(Encoding.Latin1.GetBytes("Private Sub Document_Open()\r\nSet o = CreateObject(\"WScript.Shell\")\r\nEnd Sub"))))));
        var r = new FileAnalyzer().Analyze(doc, "eski.doc");
        Assert.Equal(FileKind.Ole, r.Kind);
        Assert.Contains(r.Findings, f => f.Title == "Otomatik çalışan VBA makrosu");
        Assert.Contains(r.Findings, f => f.Title.Contains("Windows Script Host"));
    }

    [Fact]
    public void LegacyXls_Excel4MacroSheet_Detected()
    {
        var r = new FileAnalyzer().Analyze(Samples.XlsWithXlm(), "tablo.xls");
        Assert.Contains(r.Findings, f => f.Title.Contains("Excel 4.0") && f.Detail.Contains("Makro1 (gizli)"));
        Assert.Equal(Verdict.Yuksek, r.Verdict);
    }

    [Fact]
    public void Xlsm_MacroSheetPart_Detected()
    {
        var x = Samples.Zip(("[Content_Types].xml", "<Types/>"u8.ToArray()), ("xl/workbook.xml", "<workbook/>"u8.ToArray()),
            ("xl/macrosheets/sheet1.xml", "<xm:macrosheet/>"u8.ToArray()));
        var r = new FileAnalyzer().Analyze(x, "a.xlsm");
        Assert.Contains(r.Findings, f => f.Title.Contains("Excel 4.0"));
    }

    [Fact]
    public void EncryptedOoxml_InOle_Flagged()
    {
        var r = new FileAnalyzer().Analyze(Samples.Cfb(new Samples.Node("EncryptionInfo", new byte[8]), new Samples.Node("EncryptedPackage", new byte[600])), "gizli.docx");
        Assert.Contains(r.Findings, f => f.Title.Contains("parola korumalı"));
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("uyuşmuyor"));
    }
}

public class FileTypeTests
{
    [Fact]
    public void DoubleExtension_And_Rlo()
    {
        Assert.Contains(FileType.NameChecks("fatura.pdf.exe"), f => f.Severity == Severity.Yuksek && f.Title.Contains(".pdf.exe"));
        Assert.Contains(FileType.NameChecks("rapor\u202Efdp.exe"), f => f.Title.Contains("RLO"));
        Assert.Empty(FileType.NameChecks("normal.pdf"));
    }

    [Fact]
    public void MagicMismatch_PeNamedPdf_IsHigh()
    {
        var r = new FileAnalyzer().Analyze(Samples.MiniPe(new[] { "ExitProcess" }), "belge.pdf");
        Assert.Equal(FileKind.Pe, r.Kind);
        Assert.Contains(r.Findings, f => f.Severity == Severity.Yuksek && f.Title.Contains("uyuşmuyor"));
    }

    [Fact]
    public void MagicMismatch_PdfNamedDocx_IsMedium()
    {
        var r = new FileAnalyzer().Analyze(Samples.Pdf(""), "x.docx");
        Assert.Contains(r.Findings, f => f.Severity == Severity.Orta && f.Title.Contains("uyuşmuyor"));
    }

    [Theory]
    [InlineData(new byte[] { 0x25, 0x50, 0x44, 0x46, 0x2D }, "pdf", FileKind.Pdf)]
    [InlineData(new byte[] { 0x4D, 0x5A, 0x90, 0 }, "exe", FileKind.Pe)]
    [InlineData(new byte[] { 0x7B, 0x5C, 0x72, 0x74, 0x66, 0x31 }, "rtf", FileKind.Rtf)]
    [InlineData(new byte[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07 }, "rar", FileKind.Rar)]
    public void Magic_Detection(byte[] head, string ext, FileKind kind) => Assert.Equal(kind, FileType.Detect(head, ext));

    [Fact]
    public void Entropy_Bounds()
    {
        Assert.Equal(0, Entropy.Shannon(new byte[1000]));
        Assert.Equal(8.0, Entropy.Shannon(Enumerable.Range(0, 256 * 4).Select(i => (byte)i).ToArray()), 6);
        Assert.Equal(1.0, Entropy.Shannon(new byte[] { 0, 1, 0, 1 }), 6);
    }

    [Fact]
    public void SizeLimit_Enforced()
    {
        var path = Path.Combine(Path.GetTempPath(), "ft-big-" + Guid.NewGuid() + ".bin");
        using (var fs = File.Create(path)) fs.SetLength(FileAnalyzer.MaxSize + 1);
        try { Assert.Throws<FileTooLargeException>(() => new FileAnalyzer().AnalyzeFile(path)); }
        finally { File.Delete(path); }
    }
}

public class StringAndIocTests
{
    [Fact]
    public void Strings_AsciiAndUtf16_Classified()
    {
        var data = Encoding.ASCII.GetBytes("\0\0http://evil.example.invalid/a.exe\0\0VirtualAlloc\0\0")
            .Concat(Encoding.Unicode.GetBytes("C:\\Users\\Public\\run.bat\0")).ToArray();
        var s = StringExtractor.Extract(data);
        Assert.Contains(s, x => x.Kind == StringKind.Url);
        Assert.Contains(s, x => x.Kind == StringKind.Api && x.Text == "VirtualAlloc");
        Assert.Contains(s, x => x.Unicode && x.Kind == StringKind.Yol);
    }

    [Fact]
    public void Ioc_Defang()
    {
        var iocs = StringExtractor.Iocs(new[] { "bağlan http://evil.example.invalid/p?a=1.2 ve 8.8.8.8 ile v1.2.3.4 a@b.example.com" }, "t");
        var url = Assert.Single(iocs, i => i.Type == IocType.Url);
        Assert.Equal("hxxp://evil[.]example[.]invalid/p?a=1.2", url.Defanged);
        Assert.Contains(iocs, i => i.Type == IocType.Domain && i.Defanged == "evil[.]example[.]invalid");
        Assert.Contains(iocs, i => i.Type == IocType.Ip && i.Defanged == "8[.]8[.]8[.]8");
        Assert.DoesNotContain(iocs, i => i.Value == "1.2.3.4");
        Assert.Contains(iocs, i => i.Type == IocType.Email && i.Defanged == "a[@]b[.]example[.]com");
    }

    [Fact]
    public void Csv_InjectionSafe()
    {
        Assert.Equal("\"'=cmd|' /C calc'!A0\"", Export.CsvCell("=cmd|' /C calc'!A0"));
        Assert.Equal("\"'+1\"", Export.CsvCell("+1"));
        Assert.Equal("\"'@SUM(1)\"", Export.CsvCell("@SUM(1)"));
        Assert.Equal("\"a\"\"b\"", Export.CsvCell("a\"b"));
        var r = new FileAnalyzer().Analyze(Encoding.ASCII.GetBytes("=HYPERLINK(\"http://x.example.invalid\")"), "=evil.txt");
        Assert.Contains("\"'=evil.txt\"", Export.IocCsv(r, true));
    }

    [Fact]
    public void Markdown_ReportDefangsAndStatesStaticOnly()
    {
        var r = new FileAnalyzer().Analyze(Samples.PdfWithJs(), "a.pdf");
        var md = Export.Markdown(r);
        Assert.Contains("hxxp://example[.]invalid/landing", md);
        Assert.DoesNotContain("](http", md);
        Assert.Contains("çalıştırılmamıştır", md);
    }
}

public class VerdictTests
{
    [Fact]
    public void PlainText_NoIndicators_HonestWording()
    {
        var r = new FileAnalyzer().Analyze(Encoding.UTF8.GetBytes("Merhaba, toplantı notları.\r\n"), "not.txt");
        Assert.Equal(Verdict.Bilgi, r.Verdict);
        Assert.Equal("Açılabilir", r.Recommendation);
        Assert.Contains("risk göstergesi bulunamadı", r.Summary);
        Assert.Contains("sandbox", r.Summary);
        Assert.DoesNotContain("temiz", r.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("güvenli", r.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Scoring_Thresholds()
    {
        var r = new AnalysisResult();
        r.Add(Severity.Orta, "x", "a"); r.Add(Severity.Orta, "x", "b");
        Verdicts.Apply(r);
        Assert.Equal(Verdict.Orta, r.Verdict);
        Assert.Equal("Sandbox'ta aç", r.Recommendation);
        r.Add(Severity.Yuksek, "x", "c");
        Verdicts.Apply(r);
        Assert.Equal(Verdict.Yuksek, r.Verdict);
        Assert.Equal(70, r.Score);
    }

    [Fact]
    public void UnsignedExecutableWithoutFindings_StillSandbox()
    {
        var r = new AnalysisResult { ClaimedExtension = "exe", Kind = FileKind.Pe };
        r.Add(Severity.Dusuk, "İmza", "imzasız");
        Verdicts.Apply(r);
        Assert.Equal(Verdict.Dusuk, r.Verdict);
        Assert.Equal("Sandbox'ta aç", r.Recommendation);
    }
}

public class ContainerTests
{
    [Fact]
    public void Zip_SingleExecutable_TraversalAndEncrypted()
    {
        var zip = Samples.Zip(("fatura.pdf.exe", new byte[] { 0x4D, 0x5A }), ("../../evil.txt", "x"u8.ToArray()), ("kilitli.txt", "y"u8.ToArray()));
        // Üçüncü girdinin "şifreli" bayrağını elle ayarla (yerel ve merkezi başlıklarda)
        var enc = zip.ToArray();
        SetEncrypted(enc, "kilitli.txt");
        var r = new FileAnalyzer().Analyze(enc, "arsiv.zip");
        Assert.Contains(r.Findings, f => f.Title.Contains("çift uzantılı"));
        Assert.Contains(r.Findings, f => f.Title.Contains("Yol geçişi"));
        Assert.Contains(r.Findings, f => f.Title.Contains("şifreli girdi"));
        Assert.Equal(Verdict.Yuksek, r.Verdict);
    }

    private static void SetEncrypted(byte[] z, string name)
    {
        var nb = Encoding.ASCII.GetBytes(name);
        for (var i = 0; i + 46 < z.Length; i++)
        {
            if (z[i] == 0x50 && z[i + 1] == 0x4B && z[i + 2] == 3 && z[i + 3] == 4 && z.AsSpan(i + 30, nb.Length).SequenceEqual(nb)) z[i + 6] |= 1;
            if (z[i] == 0x50 && z[i + 1] == 0x4B && z[i + 2] == 1 && z[i + 3] == 2 && z.AsSpan(i + 46, Math.Min(nb.Length, z.Length - i - 46)).SequenceEqual(nb)) z[i + 8] |= 1;
        }
    }

    [Fact]
    public void Zip_HiddenPeWithDocExtension()
    {
        var r = new FileAnalyzer().Analyze(Samples.Zip(("resim.jpg", Samples.MiniPe())), "foto.zip");
        Assert.Contains(r.Findings, f => f.Title.Contains("Uzantısı gizlenmiş çalıştırılabilir"));
    }

    [Fact]
    public void Lnk_PowerShellEncoded_Decoded()
    {
        var cmd = Convert.ToBase64String(Encoding.Unicode.GetBytes("Write-Output 'sentetik'"));
        var lnk = Samples.Lnk(@"..\..\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-w hidden -nop -enc " + cmd, @"C:\Windows\System32\imageres.dll");
        var r = new FileAnalyzer().Analyze(lnk, "Fatura.pdf.lnk");
        Assert.Equal(FileKind.Lnk, r.Kind);
        Assert.Contains(r.Findings, f => f.Title.Contains("powershell.exe"));
        Assert.Contains(r.Findings, f => f.Title.Contains("EncodedCommand") && f.Detail.Contains("Write-Output 'sentetik'"));
        Assert.Contains(r.Findings, f => f.Title.Contains(".pdf.lnk"));
        Assert.Equal("Açma", r.Recommendation);
    }

    [Fact]
    public void Script_ObfuscationIndicators()
    {
        var js = "var a=[" + string.Join(",", Enumerable.Range(0, 40).Select(i => 100 + i)) + "];\nvar s=new ActiveXObject('WScript.Shell');\neval(String.fromCharCode.apply(null,a));\n" +
                 "var b='" + new string('A', 300) + "';";
        var r = new FileAnalyzer().Analyze(Encoding.UTF8.GetBytes(js), "odeme.js");
        Assert.Equal(FileKind.Script, r.Kind);
        Assert.Contains(r.Findings, f => f.Title.Contains("Karakter kodu"));
        Assert.Contains(r.Findings, f => f.Title.Contains("Dinamik kod"));
        Assert.Contains(r.Findings, f => f.Title.Contains("Base64"));
        Assert.Contains(r.Reports, x => x.Kind == "Betik" && x.TextPreview!.Contains("ActiveXObject"));
    }

    [Fact]
    public void Iso_ListsFilesAndFlagsExecutable()
    {
        var r = new FileAnalyzer().Analyze(Samples.Iso("INVOICE.EXE"), "fatura.iso");
        Assert.Equal(FileKind.Iso, r.Kind);
        var rep = Assert.Single(r.Reports, x => x.Kind == "Disk imajı");
        Assert.Contains(rep.Tables[0].Rows, row => row[0] == "INVOICE.EXE");
        Assert.Equal(Verdict.Yuksek, r.Verdict);
    }

    [Fact]
    public void Rtf_ObjupdateEquation_Flagged()
    {
        var rtf = Encoding.ASCII.GetBytes(@"{\rtf1{\object\objemb\objupdate{\*\objclass Equation.3}{\*\objdata 0105000002000000}}}");
        var r = new FileAnalyzer().Analyze(rtf, "belge.rtf");
        Assert.Contains(r.Findings, f => f.Title.Contains("Equation.3"));
        Assert.Contains(r.Findings, f => f.Title.Contains("objupdate"));
    }
}

public class ReputationAndSettingsTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> f) : HttpMessageHandler
    {
        public List<(HttpRequestMessage req, string body)> Seen { get; } = new();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Seen.Add((request, request.Content == null ? "" : await request.Content.ReadAsStringAsync(ct)));
            return f(request);
        }
    }

    private const string Hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    [Fact]
    public async Task OnlyHashIsSent_AndResultsParsed()
    {
        var h = new FakeHandler(req => req.RequestUri!.Host switch
        {
            "mb-api.abuse.ch" => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"query_status\":\"ok\",\"data\":[{\"signature\":\"TestFamily\",\"file_type\":\"exe\"}]}") },
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        });
        var svc = ReputationService.Create(new HttpClient(h), "abc", "vt");
        var res = await svc.LookupAsync(Hash, CancellationToken.None);
        Assert.Equal(RepStatus.Kotu, res[0].Status);
        Assert.Contains("TestFamily", res[0].Message);
        Assert.Equal(RepStatus.KayitYok, res[1].Status);
        Assert.Equal("query=get_info&hash=" + Hash, h.Seen[0].body);
        Assert.Equal("abc", h.Seen[0].req.Headers.GetValues("Auth-Key").Single());
        Assert.EndsWith("/api/v3/files/" + Hash, h.Seen[1].req.RequestUri!.AbsoluteUri);
        Assert.Equal("", h.Seen[1].body);
    }

    [Fact]
    public async Task VirusTotal_StatsAndErrors()
    {
        var h = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":5,\"suspicious\":1,\"harmless\":0,\"undetected\":60}}}}"),
        });
        var r = await new VirusTotalProvider(new HttpClient(h), "k").LookupAsync(Hash, CancellationToken.None);
        Assert.Equal(RepStatus.Kotu, r.Status);
        Assert.Contains("5 motor", r.Message);

        var limited = await new VirusTotalProvider(new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests))), "k").LookupAsync(Hash, CancellationToken.None);
        Assert.Equal(RepStatus.Limit, limited.Status);
        var bad = await new MalwareBazaarProvider(new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>") })), "k").LookupAsync(Hash, CancellationToken.None);
        Assert.Equal(RepStatus.Hata, bad.Status);
    }

    [Fact]
    public async Task InvalidHash_Rejected()
    {
        var svc = new ReputationService(Array.Empty<IReputationProvider>());
        await Assert.ThrowsAsync<ArgumentException>(() => svc.LookupAsync("not-a-hash", CancellationToken.None));
    }

    [Fact]
    public void Settings_KeysEncryptedWithDpapi_OnlineOffByDefault()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ft-set-" + Guid.NewGuid());
        try
        {
            var s = new SettingsStore(dir);
            Assert.False(s.Settings.OnlineEnabled);
            s.SetKey(SettingsStore.VirusTotal, "gizli-anahtar-123");
            s.Save();
            Assert.DoesNotContain("gizli-anahtar-123", File.ReadAllText(s.FilePath));
            Assert.Equal("gizli-anahtar-123", new SettingsStore(dir).GetKey(SettingsStore.VirusTotal));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }
}

/// <summary>CRYPTON_FT_SAMPLES_OUT tanımlıysa tanıtım için sentetik örnek dosyaları yazar (gerçek zararlı değildir).</summary>
public class SampleWriter
{
    [Fact]
    public void WriteDemoSamples()
    {
        var dir = Environment.GetEnvironmentVariable("CRYPTON_FT_SAMPLES_OUT");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, "sentetik-fatura.pdf"), Samples.PdfWithJs());
        File.WriteAllBytes(Path.Combine(dir, "sentetik-teklif.docm"), Samples.Docm(Samples.VbaProject()));
        File.WriteAllBytes(Path.Combine(dir, "sentetik-cv.docx"), Samples.DocxTemplateInjection());
    }
}
