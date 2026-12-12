using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;

namespace Crypton.FileTriage.Pe;

public sealed record PeSection(string Name, uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize, double Entropy, bool Read, bool Write, bool Execute)
{
    public bool Rwx => Write && Execute;
    public string Flags => (Read ? "R" : "-") + (Write ? "W" : "-") + (Execute ? "X" : "-");
}

public sealed record PeImport(string Dll, string Function);

public sealed class PeInfo
{
    public string Machine { get; set; } = "";
    public bool Is64 { get; set; }
    public bool IsDll { get; set; }
    public bool IsDriver { get; set; }
    public bool IsDotNet { get; set; }
    public DateTime? Timestamp { get; set; }
    public uint RawTimestamp { get; set; }
    public string Subsystem { get; set; } = "";
    public string Characteristics { get; set; } = "";
    public string DllCharacteristics { get; set; } = "";
    public uint EntryPointRva { get; set; }
    public string? EntryPointSection { get; set; }
    public List<PeSection> Sections { get; } = new();
    public List<PeImport> Imports { get; } = new();
    public List<string> Exports { get; } = new();
    public long OverlayOffset { get; set; }
    public long OverlaySize { get; set; }
    public bool HasRichHeader { get; set; }
    public bool HasTls { get; set; }
    public bool HasTlsCallbacks { get; set; }
    public int ResourceCount { get; set; }
    public List<string> EmbeddedPeResources { get; } = new();
    public bool HasCertificateTable { get; set; }
    public string? Packer { get; set; }
    public string? DotNetAssemblyName { get; set; }
    public List<string> DotNetSuspicious { get; } = new();
    public List<string> DotNetPInvoke { get; } = new();
}

public enum SignatureState { Denetlenmedi, Gecerli, Imzasiz, Gecersiz, GuvenilmeyenKok, Hata }

public sealed record SignatureInfo(SignatureState State, string Message, string? Signer = null)
{
    public string StateName => State switch
    {
        SignatureState.Gecerli => "Geçerli imza",
        SignatureState.Imzasiz => "İmzasız",
        SignatureState.Gecersiz => "Geçersiz / bozulmuş imza",
        SignatureState.GuvenilmeyenKok => "Güvenilmeyen kök / sertifika",
        SignatureState.Hata => "Doğrulanamadı",
        _ => "Denetlenmedi",
    };
}

/// <summary>Authenticode doğrulaması. Dosya ÇALIŞTIRILMAZ; Windows yalnızca imza bloğunu okur.</summary>
public interface ISignatureVerifier
{
    SignatureInfo Verify(string path);
}

/// <summary>PE başlıklarını yalnızca bayt düzeyinde ayrıştırır. Assembly.Load veya LoadLibrary KULLANILMAZ.</summary>
public static class PeAnalyzer
{
    private static readonly Dictionary<string, string> PackerSections = new(StringComparer.OrdinalIgnoreCase)
    {
        ["UPX0"] = "UPX", ["UPX1"] = "UPX", ["UPX2"] = "UPX", [".aspack"] = "ASPack", [".adata"] = "ASPack", ["ASPack"] = "ASPack",
        [".MPRESS1"] = "MPRESS", [".MPRESS2"] = "MPRESS", [".petite"] = "Petite", [".nsp0"] = "NsPack", [".nsp1"] = "NsPack",
        [".themida"] = "Themida", [".winlice"] = "WinLicense", [".vmp0"] = "VMProtect", [".vmp1"] = "VMProtect", [".vmp2"] = "VMProtect",
        [".enigma1"] = "Enigma", [".enigma2"] = "Enigma", ["PEC2"] = "PECompact", ["pec1"] = "PECompact", [".perplex"] = "Perplex",
        ["MEW"] = "MEW", [".packed"] = "Bilinmeyen paketleyici", [".boom"] = "Boomerang", ["kkrunchy"] = "kkrunchy", [".yP"] = "Y0da",
    };

    private static readonly HashSet<string> StandardSections = new(StringComparer.OrdinalIgnoreCase)
    {
        ".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss", ".CRT", ".didat", ".gfids",
        ".00cfg", ".xdata", ".sxdata", ".giats", ".textbss", ".orpc", "CODE", "DATA", "BSS", ".itext", ".fptable", ".retplne",
        ".voltbl", ".mrdata", "INIT", "PAGE", ".debug", ".ndata", ".wixburn", ".shared", "_RDATA", ".rodata", ".buildid", ".eh_fram",
    };

    public static readonly (string[] apis, Severity sev, string title)[] Combos =
    {
        (new[] { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread" }, Severity.Yuksek, "Süreç enjeksiyonu deseni (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)"),
        (new[] { "NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext" }, Severity.Yuksek, "Process hollowing deseni"),
        (new[] { "URLDownloadToFile", "WinExec" }, Severity.Yuksek, "İndir ve çalıştır deseni (URLDownloadToFile + WinExec)"),
        (new[] { "URLDownloadToFile", "ShellExecute" }, Severity.Yuksek, "İndir ve çalıştır deseni (URLDownloadToFile + ShellExecute)"),
        (new[] { "SetWindowsHookEx", "GetAsyncKeyState" }, Severity.Orta, "Klavye kancası / tuş kaydı göstergesi"),
        (new[] { "CryptEncrypt", "FindFirstFile" }, Severity.Orta, "Dosya gezinme + şifreleme (fidye yazılımı olabilir)"),
    };

    public static readonly Dictionary<string, string> ApiReasons = new(StringComparer.OrdinalIgnoreCase)
    {
        ["VirtualAlloc"] = "bellekte çalıştırılabilir alan ayırma", ["VirtualAllocEx"] = "başka süreçte bellek ayırma",
        ["VirtualProtect"] = "bellek korumasını değiştirme", ["WriteProcessMemory"] = "başka sürecin belleğine yazma",
        ["CreateRemoteThread"] = "başka süreçte iş parçacığı başlatma", ["NtUnmapViewOfSection"] = "process hollowing",
        ["SetThreadContext"] = "iş parçacığı bağlamını değiştirme", ["QueueUserAPC"] = "APC enjeksiyonu",
        ["LoadLibrary"] = "çalışma anında DLL yükleme", ["GetProcAddress"] = "API adreslerini dinamik çözme",
        ["WinExec"] = "komut çalıştırma", ["ShellExecute"] = "program/komut başlatma", ["CreateProcess"] = "süreç başlatma",
        ["URLDownloadToFile"] = "internetten dosya indirme", ["InternetOpenUrl"] = "HTTP bağlantısı", ["InternetReadFile"] = "HTTP'den veri okuma",
        ["WinHttpSendRequest"] = "HTTP isteği", ["CryptEncrypt"] = "veri şifreleme", ["BCryptEncrypt"] = "veri şifreleme",
        ["RegSetValueEx"] = "kayıt defterine yazma (kalıcılık olabilir)", ["RegCreateKeyEx"] = "kayıt defteri anahtarı oluşturma",
        ["SetWindowsHookEx"] = "sistem genelinde kanca (tuş kaydı olabilir)", ["GetAsyncKeyState"] = "tuş durumu okuma",
        ["IsDebuggerPresent"] = "hata ayıklayıcı tespiti (analizden kaçınma)", ["CheckRemoteDebuggerPresent"] = "hata ayıklayıcı tespiti",
        ["AdjustTokenPrivileges"] = "yetki yükseltme", ["CreateService"] = "hizmet oluşturma (kalıcılık)", ["MiniDumpWriteDump"] = "bellek dökümü (kimlik bilgisi çalma olabilir)",
        ["OpenProcess"] = "başka sürece erişim", ["ReadProcessMemory"] = "başka sürecin belleğini okuma",
    };

    private static readonly string[] CommonApis =
    {
        "LoadLibrary", "GetProcAddress", "VirtualAlloc", "VirtualProtect", "IsDebuggerPresent", "CreateProcess", "OpenProcess", "RegSetValueEx",
        "RegCreateKeyEx", "GetKeyState", "ShellExecute", "InternetOpen", "WinHttpOpen", "WinHttpSendRequest", "CreateToolhelp32Snapshot", "Process32",
    };

    public static string? ReasonFor(string fn)
    {
        var baseName = fn.EndsWith("A") || fn.EndsWith("W") ? fn[..^1] : fn;
        if (baseName.EndsWith("Ex") && !ApiReasons.ContainsKey(baseName)) baseName = baseName[..^2];
        return ApiReasons.TryGetValue(fn, out var r) ? r : ApiReasons.TryGetValue(baseName, out r) ? r : null;
    }

    public static PeInfo? Analyze(byte[] data, AnalysisResult res, ISignatureVerifier? verifier, string? path)
    {
        PeInfo info;
        try
        {
            info = Parse(data);
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentException or InvalidOperationException or IndexOutOfRangeException)
        {
            res.Add(Severity.Orta, "PE", "PE başlığı bozuk veya standart dışı", "MZ ile başlıyor ancak PE yapısı ayrıştırılamadı: " + ex.Message);
            return null;
        }
        var rep = new StructReport("PE");
        res.Reports.Add(rep);
        rep.Prop("Mimari", info.Machine + (info.Is64 ? " (64 bit)" : " (32 bit)"));
        rep.Prop("Tür", info.IsDriver ? "Sürücü (.sys)" : info.IsDll ? "DLL" : "Çalıştırılabilir (EXE)");
        rep.Prop("Kod", info.IsDotNet ? ".NET (yönetilen) — " + (info.DotNetAssemblyName ?? "?") : "Yerel (native)");
        rep.Prop("Derleme zamanı", info.Timestamp?.ToString("yyyy-MM-dd HH:mm:ss 'UTC'") ?? $"0x{info.RawTimestamp:X8} (geçersiz/yeniden üretilebilir derleme)");
        rep.Prop("Alt sistem", info.Subsystem);
        rep.Prop("Özellikler", info.Characteristics);
        rep.Prop("DLL özellikleri", info.DllCharacteristics);
        rep.Prop("Giriş noktası", $"0x{info.EntryPointRva:X8} ({info.EntryPointSection ?? "bölüm dışı"})");
        rep.Prop("Rich başlığı", info.HasRichHeader ? "Var (MS bağlayıcı)" : "Yok");
        rep.Prop("TLS", info.HasTls ? (info.HasTlsCallbacks ? "Var, geri çağırmalar tanımlı" : "Var") : "Yok");
        rep.Prop("Kaynak sayısı", info.ResourceCount);
        rep.Prop("Ek veri (overlay)", info.OverlaySize > 0 ? $"{AnalysisResult.FormatSize(info.OverlaySize)} @ 0x{info.OverlayOffset:X}" : "Yok");
        if (info.Packer != null) rep.Prop("Paketleyici", info.Packer);

        var sec = new StructTable("Bölümler", "Ad", "Sanal adres", "Sanal boyut", "Ham boyut", "Entropi", "İzin", "Not");
        foreach (var s in info.Sections)
        {
            var notes = new List<string>();
            if (s.Rwx) notes.Add("RWX");
            if (s.Entropy >= Entropy.High) notes.Add("yüksek entropi");
            if (!StandardSections.Contains(s.Name)) notes.Add("alışılmadık ad");
            if (s.RawSize == 0 && s.VirtualSize > 0x10000) notes.Add("diskte boş, bellekte büyük");
            sec.Add(s.Name, $"0x{s.VirtualAddress:X}", s.VirtualSize.ToString("N0"), s.RawSize.ToString("N0"), s.Entropy.ToString("0.00"), s.Flags, string.Join(", ", notes));
        }
        rep.Tables.Add(sec);

        var imp = new StructTable("İçe aktarımlar", "DLL", "Fonksiyon", "Not");
        foreach (var i in info.Imports) imp.Add(i.Dll, i.Function, ReasonFor(i.Function) ?? "");
        rep.Tables.Add(imp);
        if (info.Exports.Count > 0)
        {
            var exp = new StructTable("Dışa aktarımlar", "Ad");
            foreach (var e in info.Exports) exp.Add(e);
            rep.Tables.Add(exp);
        }
        if (info.IsDotNet && (info.DotNetSuspicious.Count > 0 || info.DotNetPInvoke.Count > 0))
        {
            var dn = new StructTable(".NET başvuruları", "Tür", "Ad");
            foreach (var s in info.DotNetSuspicious) dn.Add("Şüpheli yönetilen çağrı", s);
            foreach (var s in info.DotNetPInvoke) dn.Add("P/Invoke", s);
            rep.Tables.Add(dn);
        }

        // İmza
        SignatureInfo sig = verifier != null && path != null
            ? verifier.Verify(path)
            : new(SignatureState.Denetlenmedi, info.HasCertificateTable ? "İmza bloğu var; doğrulama yapılmadı." : "İmza bloğu yok.");
        if (sig.State == SignatureState.Denetlenmedi && !info.HasCertificateTable) sig = sig with { State = SignatureState.Imzasiz };
        rep.Prop("Authenticode", sig.StateName + (sig.Signer != null ? " — " + sig.Signer : "") + (string.IsNullOrEmpty(sig.Message) ? "" : " (" + sig.Message + ")"));
        switch (sig.State)
        {
            case SignatureState.Imzasiz:
                res.Add(Severity.Dusuk, "İmza", "Dosya dijital olarak imzalanmamış", "İmzasız olması tek başına kötü amaç göstermez, ancak yayıncı doğrulanamaz.");
                break;
            case SignatureState.Gecersiz:
                res.Add(Severity.Yuksek, "İmza", "Authenticode imzası geçersiz", "İmza sonradan değiştirilmiş dosyaya ait olabilir: " + sig.Message);
                break;
            case SignatureState.GuvenilmeyenKok:
                res.Add(Severity.Orta, "İmza", "İmza güvenilmeyen bir sertifikaya dayanıyor", sig.Message);
                break;
            case SignatureState.Gecerli:
                res.Add(Severity.Bilgi, "İmza", "Geçerli Authenticode imzası", "İmzalayan: " + sig.Signer + ". Geçerli imza zararsızlık garantisi değildir (çalıntı sertifikalar kullanılabilir).");
                break;
        }
        res.Signature = sig;

        // Bulgular
        res.Add(Severity.Bilgi, "PE", info.IsDotNet ? ".NET (yönetilen) çalıştırılabilir" : "Yerel Windows çalıştırılabilir",
            "Çalıştırılabilir dosyalar açıldığında doğrudan kod çalıştırır.");
        foreach (var s in info.Sections.Where(s => s.Rwx))
            res.Add(Severity.Orta, "PE", $"Yazılabilir + çalıştırılabilir bölüm: {s.Name}", "Kendini açan (self-modifying) veya paketlenmiş kodun tipik göstergesi.");
        var hiSec = info.Sections.Where(s => s.Entropy >= Entropy.High && s.RawSize > 1024 && !s.Name.Equals(".rsrc", StringComparison.OrdinalIgnoreCase)).ToList();
        if (hiSec.Count > 0)
            res.Add(Severity.Orta, "PE", "Yüksek entropili bölüm(ler): " + string.Join(", ", hiSec.Select(s => $"{s.Name} ({s.Entropy:0.00})")),
                "Kod bölümünde yüksek entropi paketlenmiş veya şifrelenmiş yükü gösterir; gerçek kod statik olarak görünmez.");
        if (info.Packer != null)
            res.Add(Severity.Orta, "PE", "Paketleyici izi: " + info.Packer, "Paketlenmiş dosyalarda gerçek davranış statik incelemede gizlenir.");
        var odd = info.Sections.Where(s => !StandardSections.Contains(s.Name) && !PackerSections.ContainsKey(s.Name)).Select(s => s.Name).ToList();
        if (odd.Count > 0) res.Add(Severity.Dusuk, "PE", "Alışılmadık bölüm adları: " + string.Join(", ", odd.Select(n => n.Length == 0 ? "(boş)" : n)));
        if (info.EntryPointRva != 0 && info.EntryPointSection == null && !info.IsDotNet)
            res.Add(Severity.Orta, "PE", "Giriş noktası hiçbir bölümün içinde değil");
        else if (info.EntryPointSection != null && info.Sections.Count > 1 && info.EntryPointSection == info.Sections[^1].Name && !info.IsDotNet)
            res.Add(Severity.Dusuk, "PE", "Giriş noktası son bölümde (" + info.EntryPointSection + ")", "Paketleyicilerde ve virüs bulaşmış dosyalarda görülür.");
        if (info.HasTlsCallbacks)
            res.Add(Severity.Dusuk, "PE", "TLS geri çağırmaları var", "Kod, giriş noktasından önce çalışabilir (analizden kaçınma için kullanılır).");
        foreach (var e in info.EmbeddedPeResources)
            res.Add(Severity.Orta, "PE", "Kaynaklarda gömülü çalıştırılabilir: " + e, "Damlatıcı (dropper) davranışının tipik göstergesi.");
        if (info.OverlaySize > 0)
        {
            var ov = data.AsSpan((int)info.OverlayOffset, (int)Math.Min(info.OverlaySize, int.MaxValue));
            var ovEnt = Entropy.Shannon(ov);
            var sev = FileType.StartsWith(ov, "MZ"u8) ? Severity.Orta : info.OverlaySize > data.Length / 2 && ovEnt > Entropy.High ? Severity.Dusuk : Severity.Bilgi;
            res.Add(sev, "PE", $"Ek veri (overlay): {AnalysisResult.FormatSize(info.OverlaySize)}, entropi {ovEnt:0.00}",
                FileType.StartsWith(ov, "MZ"u8) ? "Overlay başka bir PE ile başlıyor." : "Kurulum paketleri ve kendiliğinden açılan arşivlerde normaldir; gizli yük de taşıyabilir.");
        }
        if (info.RawTimestamp != 0 && info.Timestamp is { } ts && ts > DateTime.UtcNow.AddDays(2))
            res.Add(Severity.Dusuk, "PE", "Derleme zamanı gelecekte: " + ts.ToString("yyyy-MM-dd"), "Zaman damgası değiştirilmiş olabilir.");

        var fnames = info.Imports.Select(i => i.Function).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool Has(string api) => fnames.Any(f => f.Equals(api, StringComparison.OrdinalIgnoreCase) || f.Equals(api + "A", StringComparison.OrdinalIgnoreCase)
                                               || f.Equals(api + "W", StringComparison.OrdinalIgnoreCase) || f.StartsWith(api + "Ex", StringComparison.OrdinalIgnoreCase));
        foreach (var (apis, sevc, title) in Combos)
            if (apis.All(Has)) res.Add(sevc, "İçe aktarım", title, string.Join(", ", apis));
        var flagged = info.Imports.Select(i => i.Function).Distinct().Where(f => ReasonFor(f) != null).ToList();
        // Meşru programlarda da çok yaygın olan API'ler tek başına puan getirmez.
        var rare = flagged.Where(f => !CommonApis.Any(c => f.StartsWith(c, StringComparison.OrdinalIgnoreCase))).ToList();
        if (flagged.Count > 0)
            res.Add(rare.Count >= 3 ? Severity.Orta : rare.Count >= 1 ? Severity.Dusuk : Severity.Bilgi, "İçe aktarım",
                $"{flagged.Count} dikkat çekici API içe aktarılıyor ({rare.Count} nadir)",
                string.Join(", ", rare.Concat(flagged.Except(rare)).Take(25).Select(f => $"{f} ({ReasonFor(f)})")));
        if (!info.IsDotNet && info.Imports.Count > 0 && info.Imports.Count <= 6 && fnames.Contains("GetProcAddress") && fnames.Any(f => f.StartsWith("LoadLibrary")))
            res.Add(Severity.Orta, "İçe aktarım", "Çok az içe aktarım + LoadLibrary/GetProcAddress", "API'ler çalışma anında çözülüyor; paketlenmiş dosyaların tipik izidir.");
        if (!info.IsDotNet && info.Imports.Count == 0 && !info.IsDriver)
            res.Add(Severity.Orta, "İçe aktarım", "Hiç içe aktarım yok", "Normal programlar sistem DLL'lerini içe aktarır; gizlenmiş yükleyici olabilir.");
        foreach (var s in info.DotNetSuspicious.Take(1))
            res.Add(Severity.Dusuk, ".NET", $"{info.DotNetSuspicious.Count} şüpheli yönetilen çağrı başvurusu", string.Join(", ", info.DotNetSuspicious.Take(20)));
        if (info.DotNetPInvoke.Any(p => ReasonFor(p.Split('!').Last()) != null))
            res.Add(Severity.Orta, ".NET", "P/Invoke ile şüpheli yerel API", string.Join(", ", info.DotNetPInvoke.Where(p => ReasonFor(p.Split('!').Last()) != null).Take(20)));
        return info;
    }

    public static PeInfo Parse(byte[] data)
    {
        var info = new PeInfo();
        using var pe = new PEReader(ImmutableArray.Create(data));
        var h = pe.PEHeaders;
        var coff = h.CoffHeader;
        var opt = h.PEHeader ?? throw new BadImageFormatException("İsteğe bağlı başlık (optional header) yok.");
        info.Machine = coff.Machine switch
        {
            Machine.I386 => "x86 (i386)",
            Machine.Amd64 => "x64 (AMD64)",
            Machine.Arm64 => "ARM64",
            Machine.ArmThumb2 => "ARM Thumb-2",
            Machine.Arm => "ARM",
            Machine.IA64 => "Itanium",
            _ => coff.Machine.ToString(),
        };
        info.Is64 = opt.Magic == PEMagic.PE32Plus;
        info.IsDll = coff.Characteristics.HasFlag(Characteristics.Dll);
        info.IsDriver = opt.Subsystem == Subsystem.Native;
        info.RawTimestamp = (uint)coff.TimeDateStamp;
        if (info.RawTimestamp != 0 && info.RawTimestamp != 0xFFFFFFFF)
        {
            var ts = DateTime.UnixEpoch.AddSeconds(info.RawTimestamp);
            // Yeniden üretilebilir derlemelerde alan bir karma değerdir
            if (ts.Year >= 1995 && ts < DateTime.UtcNow.AddYears(5)) info.Timestamp = ts;
        }
        info.Subsystem = opt.Subsystem switch
        {
            Subsystem.WindowsGui => "Windows GUI",
            Subsystem.WindowsCui => "Konsol",
            Subsystem.Native => "Yerel (sürücü)",
            Subsystem.EfiApplication => "EFI uygulaması",
            _ => opt.Subsystem.ToString(),
        };
        info.Characteristics = coff.Characteristics.ToString();
        info.DllCharacteristics = opt.DllCharacteristics.ToString();
        info.EntryPointRva = (uint)opt.AddressOfEntryPoint;

        long lastRaw = h.PEHeaderStartOffset;
        foreach (var s in h.SectionHeaders)
        {
            var raw = (uint)s.PointerToRawData;
            var rawSize = (uint)s.SizeOfRawData;
            var avail = raw < data.Length ? (int)Math.Min(rawSize, (uint)(data.Length - raw)) : 0;
            var ent = avail > 0 ? Entropy.Shannon(data.AsSpan((int)raw, avail)) : 0;
            var c = s.SectionCharacteristics;
            info.Sections.Add(new PeSection(s.Name, (uint)s.VirtualAddress, (uint)s.VirtualSize, raw, rawSize, ent,
                c.HasFlag(SectionCharacteristics.MemRead), c.HasFlag(SectionCharacteristics.MemWrite), c.HasFlag(SectionCharacteristics.MemExecute)));
            if (rawSize > 0) lastRaw = Math.Max(lastRaw, (long)raw + rawSize);
            if (info.EntryPointRva >= s.VirtualAddress && info.EntryPointRva < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData))
                info.EntryPointSection = s.Name;
        }
        foreach (var s in info.Sections)
            if (PackerSections.TryGetValue(s.Name, out var p)) { info.Packer = p; break; }
        if (info.Packer == null && data.AsSpan(0, Math.Min(data.Length, 0x400)).IndexOf("UPX!"u8) >= 0) info.Packer = "UPX";

        // Sertifika tablosu dosya ofseti kullanır (RVA değil)
        var cert = opt.CertificateTableDirectory;
        info.HasCertificateTable = cert.Size > 0;
        long end = data.Length;
        if (cert.Size > 0 && cert.RelativeVirtualAddress >= lastRaw && cert.RelativeVirtualAddress + (long)cert.Size >= data.Length - 8)
            end = cert.RelativeVirtualAddress;
        if (lastRaw < end)
        {
            info.OverlayOffset = lastRaw;
            info.OverlaySize = end - lastRaw;
        }

        // Rich başlığı: DOS stub ile PE başlığı arasında "Rich" işareti
        var lfanew = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(0x3C));
        if (lfanew > 0x80 && lfanew <= data.Length) info.HasRichHeader = data.AsSpan(0x80, lfanew - 0x80).IndexOf("Rich"u8) >= 0;

        var map = new RvaMap(h, data);
        ParseImports(opt.ImportTableDirectory, map, info);
        ParseExports(opt.ExportTableDirectory, map, info);
        var tls = opt.ThreadLocalStorageTableDirectory;
        if (tls.Size > 0 && map.ToOffset(tls.RelativeVirtualAddress) is int to)
        {
            info.HasTls = true;
            var cbVa = info.Is64 ? (long)map.U64(to + 24) : map.U32(to + 12);
            info.HasTlsCallbacks = cbVa != 0;
        }
        ParseResources(opt.ResourceTableDirectory, map, info, data);

        if (h.CorHeader != null)
        {
            info.IsDotNet = true;
            try { ParseDotNet(pe, info); }
            catch (BadImageFormatException) { info.DotNetAssemblyName = "(meta veri okunamadı)"; }
        }
        return info;
    }

    private sealed class RvaMap(PEHeaders h, byte[] data)
    {
        public byte[] Data { get; } = data;
        public int? ToOffset(int rva)
        {
            foreach (var s in h.SectionHeaders)
            {
                var size = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
                {
                    var off = rva - s.VirtualAddress + s.PointerToRawData;
                    return off >= 0 && off < Data.Length ? off : null;
                }
            }
            return rva >= 0 && rva < h.PEHeader!.SizeOfHeaders && rva < Data.Length ? rva : null;
        }
        public uint U32(int off) => off >= 0 && off + 4 <= Data.Length ? BinaryPrimitives.ReadUInt32LittleEndian(Data.AsSpan(off)) : 0;
        public ulong U64(int off) => off >= 0 && off + 8 <= Data.Length ? BinaryPrimitives.ReadUInt64LittleEndian(Data.AsSpan(off)) : 0;
        public ushort U16(int off) => off >= 0 && off + 2 <= Data.Length ? BinaryPrimitives.ReadUInt16LittleEndian(Data.AsSpan(off)) : (ushort)0;
        public string Str(int rva, int max = 256)
        {
            if (ToOffset(rva) is not int off) return "";
            var end = off;
            while (end < Data.Length && end - off < max && Data[end] != 0) end++;
            return Encoding.ASCII.GetString(Data, off, end - off);
        }
    }

    private static void ParseImports(DirectoryEntry dir, RvaMap m, PeInfo info)
    {
        if (dir.Size == 0 || m.ToOffset(dir.RelativeVirtualAddress) is not int off) return;
        var is64 = info.Is64;
        for (var n = 0; n < 512; n++, off += 20)
        {
            var oft = m.U32(off);
            var nameRva = m.U32(off + 12);
            var ft = m.U32(off + 16);
            if (nameRva == 0 && ft == 0) break;
            var dll = m.Str((int)nameRva).ToLowerInvariant();
            var thunk = oft != 0 ? oft : ft;
            if (m.ToOffset((int)thunk) is not int t) { info.Imports.Add(new(dll, "(okunamadı)")); continue; }
            for (var k = 0; k < 4096; k++)
            {
                ulong v = is64 ? m.U64(t + k * 8) : m.U32(t + k * 4);
                if (v == 0) break;
                var byOrdinal = is64 ? (v & 0x8000000000000000) != 0 : (v & 0x80000000) != 0;
                info.Imports.Add(new(dll, byOrdinal ? "#" + (v & 0xFFFF) : m.Str((int)(v & 0x7FFFFFFF) + 2)));
            }
        }
    }

    private static void ParseExports(DirectoryEntry dir, RvaMap m, PeInfo info)
    {
        if (dir.Size == 0 || m.ToOffset(dir.RelativeVirtualAddress) is not int off) return;
        var count = (int)Math.Min(m.U32(off + 24), 5000);
        var names = m.U32(off + 32);
        if (m.ToOffset((int)names) is not int no) return;
        for (var i = 0; i < count; i++) info.Exports.Add(m.Str((int)m.U32(no + i * 4)));
    }

    private static void ParseResources(DirectoryEntry dir, RvaMap m, PeInfo info, byte[] data)
    {
        if (dir.Size == 0 || m.ToOffset(dir.RelativeVirtualAddress) is not int root) return;
        var visited = new HashSet<int>();
        void Walk(int dirOff, int depth, string path)
        {
            if (depth > 3 || !visited.Add(dirOff) || visited.Count > 4000) return;
            var named = m.U16(dirOff + 12);
            var ids = m.U16(dirOff + 14);
            for (var i = 0; i < named + ids && i < 2000; i++)
            {
                var e = dirOff + 16 + i * 8;
                var nameField = m.U32(e);
                var target = m.U32(e + 4);
                var label = (nameField & 0x80000000) != 0 ? ResName(root + (int)(nameField & 0x7FFFFFFF)) : ResType(depth, nameField);
                var p = path.Length == 0 ? label : path + "/" + label;
                if ((target & 0x80000000) != 0) Walk(root + (int)(target & 0x7FFFFFFF), depth + 1, p);
                else
                {
                    info.ResourceCount++;
                    var dataEntry = root + (int)target;
                    var rva = (int)m.U32(dataEntry);
                    var size = m.U32(dataEntry + 4);
                    if (m.ToOffset(rva) is int doff && doff + 2 <= data.Length && data[doff] == 'M' && data[doff + 1] == 'Z' && size > 512)
                        info.EmbeddedPeResources.Add($"{p} ({AnalysisResult.FormatSize(size)})");
                }
            }
        }
        string ResName(int off)
        {
            var len = m.U16(off);
            return off + 2 + len * 2 <= data.Length ? Encoding.Unicode.GetString(data, off + 2, len * 2) : "?";
        }
        Walk(root, 0, "");
    }

    private static string ResType(int depth, uint id) => depth != 0 ? id.ToString() : id switch
    {
        1 => "CURSOR", 2 => "BITMAP", 3 => "ICON", 4 => "MENU", 5 => "DIALOG", 6 => "STRING", 10 => "RCDATA", 14 => "GROUP_ICON",
        16 => "VERSION", 24 => "MANIFEST", _ => id.ToString(),
    };

    private static readonly string[] ManagedSuspicious =
    {
        "Load", "LoadFrom", "LoadFile", "Invoke", "InvokeMember", "DownloadString", "DownloadData", "DownloadFile", "UploadData", "FromBase64String",
        "CreateDecryptor", "CreateEncryptor", "GetDelegateForFunctionPointer", "DefineDynamicAssembly", "CompileAssemblyFromSource", "Start",
        "SetValue", "Decompress", "WriteAllBytes", "Exec", "AddScript",
    };

    private static readonly HashSet<string> ManagedSuspiciousTypes = new(StringComparer.Ordinal)
    {
        "Assembly", "MethodInfo", "MethodBase", "WebClient", "HttpClient", "Process", "Convert", "Marshal", "RijndaelManaged", "Aes", "AssemblyBuilder",
        "CSharpCodeProvider", "Registry", "RegistryKey", "File", "PowerShell", "GZipStream", "DeflateStream", "Type",
    };

    private static void ParseDotNet(PEReader pe, PeInfo info)
    {
        var md = pe.GetMetadataReader();
        if (md.IsAssembly) info.DotNetAssemblyName = md.GetString(md.GetAssemblyDefinition().Name);
        var seen = new HashSet<string>();
        foreach (var h in md.MemberReferences)
        {
            var mr = md.GetMemberReference(h);
            var name = md.GetString(mr.Name);
            if (!ManagedSuspicious.Contains(name) || mr.Parent.Kind != HandleKind.TypeReference) continue;
            var tr = md.GetTypeReference((TypeReferenceHandle)mr.Parent);
            var tn = md.GetString(tr.Name);
            if (!ManagedSuspiciousTypes.Contains(tn)) continue;
            if (tn is "Process" && name != "Start") continue;
            if (tn is "Type" && name != "InvokeMember") continue;
            if (tn is "File" && name != "WriteAllBytes") continue;
            if (tn is "RegistryKey" or "Registry" && name != "SetValue") continue;
            var full = $"{md.GetString(tr.Namespace)}.{tn}.{name}";
            if (seen.Add(full)) info.DotNetSuspicious.Add(full);
        }
        foreach (var mh in md.MethodDefinitions)
        {
            var m = md.GetMethodDefinition(mh);
            var imp = m.GetImport();
            if (imp.Module.IsNil) continue;
            var mod = md.GetString(md.GetModuleReference(imp.Module).Name);
            var nm = imp.Name.IsNil ? md.GetString(m.Name) : md.GetString(imp.Name);
            if (info.DotNetPInvoke.Count < 500) info.DotNetPInvoke.Add($"{mod}!{nm}");
        }
    }
}
