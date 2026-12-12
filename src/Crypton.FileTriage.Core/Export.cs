using System.Text;

namespace Crypton.FileTriage;

public static class Export
{
    /// <summary>CSV hücresi: formül enjeksiyonuna karşı = + - @ sekme ve CR ile başlayan değerlerin başına ' eklenir; her hücre tırnaklanır.</summary>
    public static string CsvCell(string? v)
    {
        v ??= "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r' or '|' or '%') v = "'" + v;
        return "\"" + v.Replace("\"", "\"\"") + "\"";
    }

    public static string CsvRow(params string?[] cells) => string.Join(";", cells.Select(CsvCell));

    public static string IocCsv(AnalysisResult r, bool defanged)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CsvRow("Tür", "Değer", "Kaynak", "Dosya"));
        foreach (var i in r.Iocs) sb.AppendLine(CsvRow(i.TypeName, defanged ? i.Defanged : i.Value, i.Source, r.FileName));
        return sb.ToString();
    }

    public static string IocText(AnalysisResult r, bool defanged) =>
        string.Join(Environment.NewLine, r.Iocs.Select(i => defanged ? i.Defanged : i.Value));

    public static string FindingsCsv(AnalysisResult r)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CsvRow("Önem", "Kategori", "Bulgu", "Ayrıntı"));
        foreach (var f in r.Findings.OrderByDescending(f => f.Severity)) sb.AppendLine(CsvRow(f.SeverityName, f.Category, f.Title, f.Detail));
        return sb.ToString();
    }

    private static string Md(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    public static string Markdown(AnalysisResult r, IEnumerable<string>? reputation = null)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Crypton File Triage raporu — {Md(r.FileName)}");
        sb.AppendLine();
        sb.AppendLine($"- **Karar:** {r.VerdictName} (puan {r.Score}/100)");
        sb.AppendLine($"- **Öneri:** {r.Recommendation}");
        sb.AppendLine($"- **Özet:** {Md(r.Summary)}");
        sb.AppendLine($"- **Tür:** {r.KindDescription} (uzantı: .{r.ClaimedExtension})");
        sb.AppendLine($"- **Boyut:** {r.SizeText}, entropi {r.Entropy:0.00}");
        sb.AppendLine($"- **SHA-256:** `{r.Sha256}`");
        sb.AppendLine($"- **SHA-1:** `{r.Sha1}`");
        sb.AppendLine($"- **MD5:** `{r.Md5}`");
        sb.AppendLine($"- **İnceleme zamanı:** {r.AnalyzedAt:yyyy-MM-dd HH:mm}");
        sb.AppendLine();
        sb.AppendLine("> Yalnızca statik inceleme yapılmıştır; dosya çalıştırılmamıştır. Statik inceleme zararsızlığı kanıtlamaz.");
        sb.AppendLine();
        sb.AppendLine("## Bulgular");
        sb.AppendLine();
        sb.AppendLine("| Önem | Kategori | Bulgu | Ayrıntı |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var f in r.Findings.OrderByDescending(f => f.Severity))
            sb.AppendLine($"| {f.SeverityName} | {Md(f.Category)} | {Md(f.Title)} | {Md(Defang.DefangUrl(f.Detail))} |");
        foreach (var rep in r.Reports)
        {
            sb.AppendLine();
            sb.AppendLine($"## {rep.Kind}");
            sb.AppendLine();
            foreach (var p in rep.Properties) sb.AppendLine($"- **{Md(p.Key)}:** {Md(p.Value)}");
            foreach (var t in rep.Tables.Where(t => t.Rows.Count > 0))
            {
                sb.AppendLine();
                sb.AppendLine($"### {t.Title}");
                sb.AppendLine();
                sb.AppendLine("| " + string.Join(" | ", t.Columns.Select(Md)) + " |");
                sb.AppendLine("|" + string.Concat(t.Columns.Select(_ => "---|")));
                foreach (var row in t.Rows.Take(300)) sb.AppendLine("| " + string.Join(" | ", row.Select(c => Md(c.Contains("://") ? Defang.DefangUrl(c) : c))) + " |");
                if (t.Rows.Count > 300) sb.AppendLine($"\n_{t.Rows.Count - 300} satır daha…_");
            }
        }
        sb.AppendLine();
        sb.AppendLine("## IOC (etkisizleştirilmiş)");
        sb.AppendLine();
        foreach (var i in r.Iocs) sb.AppendLine($"- {i.TypeName}: `{i.Defanged}`");
        var rep2 = reputation?.ToList();
        if (rep2 is { Count: > 0 })
        {
            sb.AppendLine();
            sb.AppendLine("## Çevrimiçi itibar");
            sb.AppendLine();
            foreach (var l in rep2) sb.AppendLine("- " + Md(l));
        }
        return sb.ToString();
    }
}
