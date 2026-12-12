using System.Text;

namespace Crypton.FileTriage;

public enum FileKind
{
    Unknown, Pe, Elf, MachO, Pdf, Ole, Ooxml, Zip, Rar, SevenZip, Gzip, Cab, Rtf, Lnk, Iso, DiskImage,
    Script, Text, Png, Jpeg, Gif, Bmp, Html,
}

public static class FileType
{
    public static readonly string[] ExecutableExts = { "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "pif" };
    public static readonly string[] ScriptExts = { "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "psm1", "bat", "cmd", "sct", "jar" };
    public static readonly string[] DocumentExts =
    {
        "pdf", "doc", "docx", "docm", "dot", "dotx", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltm", "xla", "xlam",
        "ppt", "pptx", "pptm", "pps", "ppsx", "ppsm", "pot", "potm", "rtf", "txt", "jpg", "jpeg", "png", "gif", "bmp",
        "mp3", "mp4", "avi", "csv", "htm", "html", "odt", "ods", "zip", "rar",
    };
    public static readonly string[] ArchiveExts = { "zip", "rar", "7z", "gz", "tgz", "cab", "iso", "img", "vhd", "vhdx", "tar", "ace", "arj" };

    /// <summary>Çift tıklandığında doğrudan kod çalıştırabilen türler.</summary>
    public static readonly string[] RiskyExts = ExecutableExts.Concat(ScriptExts).Concat(new[]
    {
        "lnk", "url", "iso", "img", "vhd", "vhdx", "msc", "reg", "appx", "msix", "application", "settingcontent-ms", "chm", "library-ms", "inf",
        "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "ppsm", "potm", "one",
    }).ToArray();

    public static string Ext(string name)
    {
        var e = Path.GetExtension(name);
        return string.IsNullOrEmpty(e) ? "" : e.TrimStart('.').ToLowerInvariant();
    }

    public static bool StartsWith(ReadOnlySpan<byte> d, ReadOnlySpan<byte> sig) => d.Length >= sig.Length && d[..sig.Length].SequenceEqual(sig);

    public static FileKind Detect(ReadOnlySpan<byte> d, string ext)
    {
        if (StartsWith(d, "MZ"u8)) return FileKind.Pe;
        if (StartsWith(d, new byte[] { 0x7F, 0x45, 0x4C, 0x46 })) return FileKind.Elf;
        if (StartsWith(d, new byte[] { 0xCF, 0xFA, 0xED, 0xFE }) || StartsWith(d, new byte[] { 0xCE, 0xFA, 0xED, 0xFE })) return FileKind.MachO;
        if (IndexOf(d[..Math.Min(d.Length, 1024)], "%PDF-"u8) >= 0) return FileKind.Pdf;
        if (StartsWith(d, new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 })) return FileKind.Ole;
        if (StartsWith(d, "PK\x03\x04"u8) || StartsWith(d, "PK\x05\x06"u8)) return FileKind.Zip;
        if (StartsWith(d, "Rar!"u8)) return FileKind.Rar;
        if (StartsWith(d, new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C })) return FileKind.SevenZip;
        if (StartsWith(d, new byte[] { 0x1F, 0x8B })) return FileKind.Gzip;
        if (StartsWith(d, "MSCF"u8)) return FileKind.Cab;
        if (StartsWith(d, "{\\rt"u8)) return FileKind.Rtf;
        if (StartsWith(d, new byte[] { 0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0 })) return FileKind.Lnk;
        if (d.Length > 0x8006 && d.Slice(0x8001, 5).SequenceEqual("CD001"u8)) return FileKind.Iso;
        if (StartsWith(d, new byte[] { 0x89, 0x50, 0x4E, 0x47 })) return FileKind.Png;
        if (StartsWith(d, new byte[] { 0xFF, 0xD8, 0xFF })) return FileKind.Jpeg;
        if (StartsWith(d, "GIF8"u8)) return FileKind.Gif;
        if (StartsWith(d, "BM"u8) && ext == "bmp") return FileKind.Bmp;
        if (ext is "img" or "vhd" or "vhdx" && d.Length >= 512 && d[510] == 0x55 && d[511] == 0xAA) return FileKind.DiskImage;
        if (LooksLikeText(d))
        {
            if (ScriptExts.Contains(ext)) return FileKind.Script;
            var head = Encoding.Latin1.GetString(d[..Math.Min(d.Length, 512)]).TrimStart('\uFEFF', '\u00EF', '\u00BB', '\u00BF', ' ', '\r', '\n', '\t').ToLowerInvariant();
            if (head.StartsWith("<!doctype html") || head.StartsWith("<html") || head.Contains("<hta:application")) return ext == "hta" ? FileKind.Script : FileKind.Html;
            return FileKind.Text;
        }
        return FileKind.Unknown;
    }

    public static string Describe(FileKind k) => k switch
    {
        FileKind.Pe => "Windows çalıştırılabilir (PE)",
        FileKind.Elf => "Linux çalıştırılabilir (ELF)",
        FileKind.MachO => "macOS çalıştırılabilir (Mach-O)",
        FileKind.Pdf => "PDF belgesi",
        FileKind.Ole => "OLE bileşik dosya (eski Office: doc/xls/ppt, msi vb.)",
        FileKind.Ooxml => "Office Open XML belgesi (docx/xlsx/pptx…)",
        FileKind.Zip => "ZIP arşivi",
        FileKind.Rar => "RAR arşivi",
        FileKind.SevenZip => "7-Zip arşivi",
        FileKind.Gzip => "GZIP arşivi",
        FileKind.Cab => "CAB arşivi",
        FileKind.Rtf => "RTF belgesi",
        FileKind.Lnk => "Windows kısayolu (LNK)",
        FileKind.Iso => "ISO 9660 disk imajı",
        FileKind.DiskImage => "Disk imajı (IMG/VHD)",
        FileKind.Script => "Betik (metin)",
        FileKind.Text => "Düz metin",
        FileKind.Html => "HTML",
        FileKind.Png => "PNG resmi",
        FileKind.Jpeg => "JPEG resmi",
        FileKind.Gif => "GIF resmi",
        FileKind.Bmp => "BMP resmi",
        _ => "Bilinmeyen / ikili veri",
    };

    /// <summary>Uzantının beklediği türler. Boş dizi: denetlenmez.</summary>
    public static FileKind[] Expected(string ext) => ext switch
    {
        "exe" or "dll" or "sys" or "scr" or "cpl" or "ocx" or "drv" or "efi" or "com" or "pif" => new[] { FileKind.Pe },
        "pdf" => new[] { FileKind.Pdf },
        "doc" or "xls" or "ppt" or "dot" or "xlt" or "pps" or "pot" or "msi" or "msg" => new[] { FileKind.Ole },
        "docx" or "docm" or "dotx" or "dotm" or "xlsx" or "xlsm" or "xltx" or "xltm" or "xlam" or "xlsb" or "pptx" or "pptm" or "ppsx" or "ppsm" or "potm" =>
            new[] { FileKind.Ooxml, FileKind.Ole /* parola korumalı OOXML OLE içinde saklanır */ },
        "zip" or "jar" or "apk" => new[] { FileKind.Zip, FileKind.Ooxml },
        "rar" => new[] { FileKind.Rar },
        "7z" => new[] { FileKind.SevenZip },
        "gz" or "tgz" => new[] { FileKind.Gzip },
        "cab" => new[] { FileKind.Cab },
        "rtf" => new[] { FileKind.Rtf },
        "lnk" => new[] { FileKind.Lnk },
        "iso" => new[] { FileKind.Iso },
        "png" => new[] { FileKind.Png },
        "jpg" or "jpeg" => new[] { FileKind.Jpeg },
        "gif" => new[] { FileKind.Gif },
        "txt" or "csv" or "log" or "md" or "xml" or "json" => new[] { FileKind.Text, FileKind.Html, FileKind.Script },
        "js" or "jse" or "vbs" or "vbe" or "wsf" or "hta" or "ps1" or "psm1" or "bat" or "cmd" or "sct" => new[] { FileKind.Script, FileKind.Text, FileKind.Html },
        "htm" or "html" => new[] { FileKind.Html, FileKind.Text },
        _ => Array.Empty<FileKind>(),
    };

    public static bool LooksLikeText(ReadOnlySpan<byte> d)
    {
        if (d.Length == 0) return false;
        var n = Math.Min(d.Length, 4096);
        if (n >= 2 && ((d[0] == 0xFF && d[1] == 0xFE) || (d[0] == 0xFE && d[1] == 0xFF))) return true;
        var bad = 0;
        for (var i = 0; i < n; i++)
        {
            var b = d[i];
            if (b == 0) return false;
            if (b < 0x09 || (b > 0x0D && b < 0x20 && b != 0x1B)) bad++;
        }
        return bad * 100 / n < 2;
    }

    /// <summary>Çift uzantı (fatura.pdf.exe), RLO karakteri ve uzantıyı gizleyen boşluklar.</summary>
    public static IEnumerable<Finding> NameChecks(string name)
    {
        if (name.Contains('\u202E'))
            yield return new(Severity.Yuksek, "Dosya adı", "Dosya adında sağdan-sola (RLO) karakteri var",
                "U+202E karakteri gerçek uzantıyı tersine çevirip gizlemek için kullanılır.");
        var parts = name.Split('.');
        if (parts.Length >= 3)
        {
            var last = parts[^1].ToLowerInvariant().Trim();
            var prev = parts[^2].ToLowerInvariant().Trim();
            if (RiskyExts.Contains(last) && DocumentExts.Contains(prev))
                yield return new(Severity.Yuksek, "Dosya adı", $"Çift uzantı: .{prev}.{last}",
                    $"Dosya .{prev} gibi görünse de gerçek uzantısı .{last}; Windows uzantıları gizlediğinde kullanıcı yanıltılır.");
            else if (DocumentExts.Contains(prev) && last.Length > 0 && !DocumentExts.Contains(last))
                yield return new(Severity.Dusuk, "Dosya adı", $"Çift uzantı: .{prev}.{last}");
        }
        if (System.Text.RegularExpressions.Regex.IsMatch(name, @"\s{5,}\S*\.\w+$"))
            yield return new(Severity.Orta, "Dosya adı", "Uzantıdan önce çok sayıda boşluk", "Uzun boşluklar gerçek uzantıyı görünür alanın dışına itmek için kullanılır.");
    }

    public static int IndexOf(ReadOnlySpan<byte> hay, ReadOnlySpan<byte> needle) => hay.IndexOf(needle);
}
