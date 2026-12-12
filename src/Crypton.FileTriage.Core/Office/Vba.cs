using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.FileTriage.Office;

public sealed record VbaModule(string Name, string StreamName, string? Source);

public sealed record MacroHit(string Keyword, Severity Severity, string Meaning, string Module);

/// <summary>VBA projesini (MS-OVBA) yalnızca okuyup açar; makro asla çalıştırılmaz.</summary>
public static class Vba
{
    /// <summary>MS-OVBA 2.4.1 sıkıştırılmış kapsayıcıyı açar. Bozuksa o ana kadar açılanı döndürür.</summary>
    public static byte[] Decompress(ReadOnlySpan<byte> src)
    {
        var o = new List<byte>(src.Length * 2);
        if (src.Length == 0 || src[0] != 1) throw new InvalidDataException("VBA sıkıştırma imzası yok.");
        var pos = 1;
        while (pos + 2 <= src.Length)
        {
            var header = BinaryPrimitives.ReadUInt16LittleEndian(src[pos..]);
            var size = (header & 0x0FFF) + 3;
            var compressed = (header & 0x8000) != 0;
            var chunkEnd = Math.Min(src.Length, pos + size);
            pos += 2;
            var start = o.Count;
            if (!compressed)
            {
                var n = Math.Min(4096, src.Length - pos);
                for (var i = 0; i < n; i++) o.Add(src[pos + i]);
                pos += n;
                continue;
            }
            while (pos < chunkEnd)
            {
                var flags = src[pos++];
                for (var bit = 0; bit < 8 && pos < chunkEnd; bit++)
                {
                    if ((flags & (1 << bit)) == 0) { o.Add(src[pos++]); continue; }
                    if (pos + 2 > chunkEnd) { pos = chunkEnd; break; }
                    var token = BinaryPrimitives.ReadUInt16LittleEndian(src[pos..]);
                    pos += 2;
                    var d = o.Count - start;
                    var bc = 4;
                    while ((1 << bc) < d) bc++;
                    var lengthMask = 0xFFFF >> bc;
                    var length = (token & lengthMask) + 3;
                    var offset = (token >> (16 - bc)) + 1;
                    var from = o.Count - offset;
                    if (from < start) throw new InvalidDataException("Geçersiz geri başvuru.");
                    for (var i = 0; i < length; i++) o.Add(o[from + i]);
                }
            }
            pos = chunkEnd;
        }
        return o.ToArray();
    }

    /// <summary>VBA "dir" akışından modül adlarını ve kaynak ofsetlerini okur.</summary>
    public static List<(string name, string stream, uint offset)> ParseDir(byte[] dir)
    {
        var res = new List<(string, string, uint)>();
        string? name = null, stream = null;
        uint offset = 0;
        var p = 0;
        var cp = Encoding.Latin1;
        while (p + 6 <= dir.Length)
        {
            var id = BinaryPrimitives.ReadUInt16LittleEndian(dir.AsSpan(p));
            var size = (int)BinaryPrimitives.ReadUInt32LittleEndian(dir.AsSpan(p + 2));
            p += 6;
            if (id == 0x0009) size = 6; // PROJECTVERSION: boyut alanı 4 der, gerçek veri 6 bayttır
            if (size < 0 || p + size > dir.Length) break;
            var body = dir.AsSpan(p, size);
            switch (id)
            {
                case 0x0019: name = cp.GetString(body); stream = null; offset = 0; break;
                case 0x0047: if (size > 0) name = Encoding.Unicode.GetString(body); break;
                case 0x001A: stream = cp.GetString(body); break;
                case 0x0032: if (size > 0) stream = Encoding.Unicode.GetString(body); break;
                case 0x0031: if (size >= 4) offset = BinaryPrimitives.ReadUInt32LittleEndian(body); break;
                case 0x002B:
                    if (name != null) res.Add((name, stream ?? name, offset));
                    name = null; stream = null; offset = 0;
                    break;
                case 0x0010: return res;
            }
            p += size;
        }
        return res;
    }

    /// <summary>Bir OLE kapsayıcısındaki tüm VBA projelerini bulur (dir akışı içeren "VBA" depoları).</summary>
    public static List<VbaModule> ExtractModules(Cfb cfb, List<string> errors)
    {
        var mods = new List<VbaModule>();
        foreach (var vba in cfb.Storages.Where(s => s.Name.Equals("VBA", StringComparison.OrdinalIgnoreCase)))
        {
            var children = cfb.ChildrenOf(vba).ToList();
            var dirE = children.FirstOrDefault(c => c.IsStream && c.Name.Equals("dir", StringComparison.OrdinalIgnoreCase));
            if (dirE == null) continue;
            List<(string name, string stream, uint offset)> list;
            try { list = ParseDir(Decompress(cfb.Read(dirE))); }
            catch (Exception ex) when (ex is InvalidDataException or CfbException or ArgumentException)
            {
                errors.Add("VBA dir akışı çözülemedi: " + ex.Message);
                list = new();
            }
            foreach (var (name, stream, offset) in list)
            {
                var se = children.FirstOrDefault(c => c.IsStream && c.Name.Equals(stream, StringComparison.OrdinalIgnoreCase));
                string? src = null;
                if (se != null)
                {
                    try
                    {
                        var raw = cfb.Read(se);
                        if (offset < raw.Length) src = Encoding.Latin1.GetString(Decompress(raw.AsSpan((int)offset)));
                    }
                    catch (Exception ex) when (ex is InvalidDataException or CfbException or ArgumentException)
                    {
                        errors.Add($"{name} modülü açılamadı: {ex.Message}");
                    }
                }
                mods.Add(new VbaModule(name, stream, src));
            }
            // dir okunamazsa akışları ham olarak listele
            if (list.Count == 0)
                foreach (var c in children.Where(c => c.IsStream && !c.Name.StartsWith("__SRP_") && c.Name is not ("dir" or "_VBA_PROJECT" or "PROJECT" or "PROJECTwm")))
                    mods.Add(new VbaModule(c.Name, c.Name, null));
        }
        return mods;
    }

    public static readonly (string pattern, Severity sev, string meaning)[] Keywords =
    {
        (@"\bAuto_?Open\b", Severity.Yuksek, "Belge açılınca otomatik çalışır"),
        (@"\bAutoExec\b", Severity.Yuksek, "Otomatik çalışır"),
        (@"\bDocument_Open\b", Severity.Yuksek, "Belge açılınca otomatik çalışır"),
        (@"\bWorkbook_Open\b", Severity.Yuksek, "Çalışma kitabı açılınca otomatik çalışır"),
        (@"\bAuto_?Close\b", Severity.Orta, "Belge kapanınca otomatik çalışır"),
        (@"\bDocument_Close\b", Severity.Orta, "Belge kapanınca otomatik çalışır"),
        (@"\bWorkbook_BeforeClose\b", Severity.Orta, "Kapanışta otomatik çalışır"),
        (@"\bWorkbook_Activate\b|\bDocument_ContentControlOnEnter\b|_Layout\b|_Painted\b", Severity.Orta, "Olayla otomatik tetiklenir"),
        (@"(?<!\.)\bShell\s*\(|(?<!\.)\bShell\s+[\w""]|\.ShellExecute\b|\bShellExecute\b", Severity.Yuksek, "Program/komut çalıştırma"),
        (@"\bCreateObject\b", Severity.Orta, "COM nesnesi oluşturma"),
        (@"\bGetObject\b", Severity.Orta, "COM nesnesine erişim"),
        (@"WScript\.Shell|\bWscript\b", Severity.Yuksek, "Windows Script Host kabuğu"),
        (@"Shell\.Application", Severity.Yuksek, "Kabuk uygulaması (komut çalıştırma)"),
        (@"URLDownloadToFile", Severity.Yuksek, "İnternetten dosya indirme"),
        (@"MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP", Severity.Yuksek, "HTTP isteği"),
        (@"ADODB\.Stream", Severity.Orta, "Dosyaya ikili yazma"),
        (@"\bpowershell\b", Severity.Yuksek, "PowerShell çağrısı"),
        (@"\bcmd(\.exe)?\s*/c\b", Severity.Yuksek, "Komut istemi çağrısı"),
        (@"\bmshta\b|\bregsvr32\b|\brundll32\b|\bcertutil\b|\bbitsadmin\b", Severity.Yuksek, "LOLBin (meşru araçla kod çalıştırma)"),
        (@"\bDeclare\s+(PtrSafe\s+)?(Function|Sub)\b", Severity.Orta, "Windows API bildirimi"),
        (@"VirtualAlloc|RtlMoveMemory|CreateThread|EnumSystemLocales|CallWindowProc", Severity.Yuksek, "Bellekte kabuk kodu çalıştırma"),
        (@"\bChrW?\s*\(", Severity.Dusuk, "Karakter kodundan dize oluşturma (gizleme)"),
        (@"\bStrReverse\b", Severity.Dusuk, "Ters çevrilmiş dize (gizleme)"),
        (@"\bCallByName\b", Severity.Orta, "Dinamik çağrı (gizleme)"),
        (@"\bEnviron\s*\(", Severity.Dusuk, "Ortam değişkeni okuma"),
        (@"\.SaveToFile\b|\bOpen\s+.+\s+For\s+(Binary|Output)\b", Severity.Orta, "Diske dosya yazma"),
        (@"\bKill\b|\bSetAttr\b", Severity.Dusuk, "Dosya silme / öznitelik değiştirme"),
        (@"ExecuteExcel4Macro", Severity.Yuksek, "Excel 4.0 makrosu çalıştırma"),
        (@"[A-Za-z0-9+/]{120,}={0,2}", Severity.Orta, "Uzun Base64 bloğu"),
    };

    public static List<MacroHit> Scan(string source, string module)
    {
        var hits = new List<MacroHit>();
        foreach (var (pat, sev, meaning) in Keywords)
        {
            var m = Regex.Match(source, pat, RegexOptions.IgnoreCase);
            if (m.Success) hits.Add(new MacroHit(m.Value.Length > 40 ? m.Value[..40] + "…" : m.Value, sev, meaning, module));
        }
        return hits;
    }
}
