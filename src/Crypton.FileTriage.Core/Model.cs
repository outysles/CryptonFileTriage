namespace Crypton.FileTriage;

public enum Severity { Bilgi = 0, Dusuk = 1, Orta = 2, Yuksek = 3 }

public static class SeverityText
{
    public static string Of(Severity s) => s switch
    {
        Severity.Yuksek => "Yüksek",
        Severity.Orta => "Orta",
        Severity.Dusuk => "Düşük",
        _ => "Bilgi",
    };

    public static int Weight(Severity s) => s switch
    {
        Severity.Yuksek => 40,
        Severity.Orta => 15,
        Severity.Dusuk => 5,
        _ => 0,
    };
}

public sealed record Finding(Severity Severity, string Category, string Title, string Detail = "")
{
    public string SeverityName => SeverityText.Of(Severity);
    public int Weight => SeverityText.Weight(Severity);
    /// <summary>Arayüzde gösterilen sade açıklama.</summary>
    public string Plain => PlainText.For(this);
}

public enum IocType { Url, Domain, Ip, Email, Sha256, Sha1, Md5, Path, Registry }

public sealed record Ioc(IocType Type, string Value, string Source)
{
    public string TypeName => Type switch
    {
        IocType.Url => "URL",
        IocType.Domain => "Alan adı",
        IocType.Ip => "IP",
        IocType.Email => "E-posta",
        IocType.Path => "Dosya yolu",
        IocType.Registry => "Kayıt defteri",
        _ => Type.ToString().ToUpperInvariant(),
    };
    public string Defanged => Defang.Apply(Type, Value);
}

public enum StringKind { Metin, Url, Ip, Api, Yol, Base64, Kayit, Eposta }

public sealed record ExtractedString(long Offset, string Text, StringKind Kind, bool Unicode)
{
    public string KindName => Kind switch
    {
        StringKind.Url => "URL",
        StringKind.Ip => "IP",
        StringKind.Api => "Şüpheli API",
        StringKind.Yol => "Dosya yolu",
        StringKind.Base64 => "Base64",
        StringKind.Kayit => "Kayıt defteri",
        StringKind.Eposta => "E-posta",
        _ => "Metin",
    };
    public bool Highlight => Kind != StringKind.Metin;
    public string OffsetHex => "0x" + Offset.ToString("X8");
}

/// <summary>Yapı sekmesinde gösterilen genel tablo.</summary>
public sealed class StructTable(string title, params string[] columns)
{
    public string Title { get; } = title;
    public string[] Columns { get; } = columns;
    public List<string[]> Rows { get; } = new();
    public void Add(params object?[] cells) => Rows.Add(cells.Select(c => c?.ToString() ?? "").ToArray());
}

public sealed class StructReport(string kind)
{
    /// <summary>Sekme başlığı: PE, PDF, Office, Arşiv, Betik, LNK, RTF, Disk imajı.</summary>
    public string Kind { get; } = kind;
    public List<KeyValuePair<string, string>> Properties { get; } = new();
    public List<StructTable> Tables { get; } = new();
    /// <summary>Betik / makro kaynak metni gibi salt-okunur metin önizlemesi.</summary>
    public string? TextPreview { get; set; }
    public string? TextPreviewTitle { get; set; }
    public void Prop(string k, object? v) => Properties.Add(new(k, v?.ToString() ?? ""));
}

public enum Verdict { Bilgi, Dusuk, Orta, Yuksek }

public sealed class AnalysisResult
{
    public string FileName { get; init; } = "";
    public string? FilePath { get; init; }
    public long Size { get; init; }
    public string ClaimedExtension { get; init; } = "";
    public FileKind Kind { get; set; }
    public string KindDescription { get; set; } = "";
    public string Sha256 { get; init; } = "";
    public string Sha1 { get; init; } = "";
    public string Md5 { get; init; } = "";
    public double Entropy { get; init; }
    public DateTime AnalyzedAt { get; init; } = DateTime.Now;
    public List<Finding> Findings { get; } = new();
    public List<ExtractedString> Strings { get; set; } = new();
    public List<Ioc> Iocs { get; set; } = new();
    public List<StructReport> Reports { get; } = new();
    public Pe.SignatureInfo? Signature { get; set; }
    public Pe.PeInfo? Pe { get; set; }
    /// <summary>IOC çıkarımı için ek metinler (açılmış PDF akışları, makro kaynağı, LNK argümanları…). Arayüzde gösterilmez.</summary>
    public List<string> ExtraTexts { get; } = new();
    public Verdict Verdict { get; set; }
    public int Score { get; set; }
    public string Recommendation { get; set; } = "";
    public string Summary { get; set; } = "";

    public void Add(Severity s, string category, string title, string detail = "") => Findings.Add(new(s, category, title, detail));

    public string VerdictName => Verdict switch
    {
        Verdict.Yuksek => "Yüksek risk",
        Verdict.Orta => "Orta risk",
        Verdict.Dusuk => "Düşük risk",
        _ => "Bilgi",
    };
    public string SizeText => FormatSize(Size);

    public static string FormatSize(long b) => b switch
    {
        >= 1024 * 1024 => $"{b / 1024.0 / 1024.0:0.##} MB ({b:N0} bayt)",
        >= 1024 => $"{b / 1024.0:0.##} KB ({b:N0} bayt)",
        _ => $"{b:N0} bayt",
    };
}
