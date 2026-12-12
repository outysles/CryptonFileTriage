using System.Net;
using System.Text.Json;

namespace Crypton.FileTriage.Reputation;

public enum RepStatus { Kotu, Supheli, KayitYok, Hata, Limit }

public sealed record ReputationResult(string Provider, string Hash, RepStatus Status, string Message)
{
    public string StatusText => Status switch
    {
        RepStatus.Kotu => "Kötü amaçlı",
        RepStatus.Supheli => "Şüpheli",
        RepStatus.KayitYok => "Kayıt yok",
        RepStatus.Limit => "Hız sınırı",
        _ => "Hata",
    };
}

/// <summary>Karma itibar sağlayıcısı. Yalnızca SHA-256 karması gönderilir; dosyanın kendisi asla gönderilmez.</summary>
public interface IReputationProvider
{
    string Name { get; }
    Task<ReputationResult> LookupAsync(string sha256, CancellationToken ct);
}

public sealed class HttpStatusException(HttpStatusCode code) : Exception("HTTP " + (int)code)
{
    public HttpStatusCode Code { get; } = code;
}

public abstract class HttpProvider(HttpClient http, string apiKey) : IReputationProvider
{
    protected HttpClient Http { get; } = http;
    protected string ApiKey { get; } = apiKey;
    public abstract string Name { get; }
    protected abstract Task<ReputationResult> QueryAsync(string sha256, CancellationToken ct);

    public async Task<ReputationResult> LookupAsync(string sha256, CancellationToken ct)
    {
        try
        {
            return await QueryAsync(sha256, ct).ConfigureAwait(false);
        }
        catch (HttpStatusException ex) when (ex.Code == HttpStatusCode.TooManyRequests)
        {
            return new(Name, sha256, RepStatus.Limit, "İstek sınırı aşıldı (HTTP 429).");
        }
        catch (HttpStatusException ex) when (ex.Code is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return new(Name, sha256, RepStatus.Hata, $"API anahtarı geçersiz veya yetkisiz (HTTP {(int)ex.Code}).");
        }
        catch (HttpStatusException ex)
        {
            return new(Name, sha256, RepStatus.Hata, $"Sunucu hatası (HTTP {(int)ex.Code}).");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(Name, sha256, RepStatus.Hata, "Zaman aşımı.");
        }
        catch (HttpRequestException ex)
        {
            return new(Name, sha256, RepStatus.Hata, "Bağlantı hatası: " + ex.Message);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new(Name, sha256, RepStatus.Hata, "Beklenmeyen yanıt biçimi.");
        }
    }

    protected async Task<JsonElement?> SendAsync(HttpRequestMessage req, CancellationToken ct, bool notFoundIsNull = false)
    {
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        if (notFoundIsNull && resp.StatusCode == HttpStatusCode.NotFound) return null;
        if (!resp.IsSuccessStatusCode) throw new HttpStatusException(resp.StatusCode);
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    protected static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}

/// <summary>abuse.ch MalwareBazaar — karma sorgusu (Auth-Key gerekir).</summary>
public sealed class MalwareBazaarProvider(HttpClient http, string apiKey) : HttpProvider(http, apiKey)
{
    public override string Name => "MalwareBazaar";

    protected override async Task<ReputationResult> QueryAsync(string sha256, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/")
        {
            Content = new FormUrlEncodedContent(new[] { new KeyValuePair<string, string>("query", "get_info"), new("hash", sha256) }),
        };
        req.Headers.Add("Auth-Key", ApiKey);
        var root = (await SendAsync(req, ct).ConfigureAwait(false))!.Value;
        var status = Str(root, "query_status");
        if (status is "hash_not_found" or "no_results") return new(Name, sha256, RepStatus.KayitYok, "MalwareBazaar'da kayıt yok.");
        if (status != "ok") return new(Name, sha256, RepStatus.Hata, "Sorgu durumu: " + status);
        var first = root.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Array && d.GetArrayLength() > 0 ? d[0] : default;
        return new(Name, sha256, RepStatus.Kotu, $"Bilinen zararlı örnek: imza={Str(first, "signature")}, tür={Str(first, "file_type")}.");
    }
}

/// <summary>VirusTotal API v3 — files/{sha256}.</summary>
public sealed class VirusTotalProvider(HttpClient http, string apiKey) : HttpProvider(http, apiKey)
{
    public override string Name => "VirusTotal";

    protected override async Task<ReputationResult> QueryAsync(string sha256, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + Uri.EscapeDataString(sha256));
        req.Headers.Add("x-apikey", ApiKey);
        var root = await SendAsync(req, ct, notFoundIsNull: true).ConfigureAwait(false);
        if (root == null) return new(Name, sha256, RepStatus.KayitYok, "VirusTotal'da kayıt yok (dosya hiç yüklenmemiş olabilir).");
        var stats = root.Value.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
        int Get(string n) => stats.TryGetProperty(n, out var v) && v.TryGetInt32(out var i) ? i : 0;
        var mal = Get("malicious");
        var sus = Get("suspicious");
        var total = mal + sus + Get("harmless") + Get("undetected");
        var status = mal >= 3 ? RepStatus.Kotu : mal + sus > 0 ? RepStatus.Supheli : RepStatus.KayitYok;
        return new(Name, sha256, status, $"{mal} motor kötü amaçlı, {sus} şüpheli (toplam {total}).");
    }
}

public sealed class ReputationService(IEnumerable<IReputationProvider> providers)
{
    public IReadOnlyList<IReputationProvider> Providers { get; } = providers.ToList();

    public static ReputationService Create(HttpClient http, string? abuseChKey, string? virusTotalKey)
    {
        var list = new List<IReputationProvider>();
        if (!string.IsNullOrWhiteSpace(abuseChKey)) list.Add(new MalwareBazaarProvider(http, abuseChKey.Trim()));
        if (!string.IsNullOrWhiteSpace(virusTotalKey)) list.Add(new VirusTotalProvider(http, virusTotalKey.Trim()));
        return new ReputationService(list);
    }

    public async Task<List<ReputationResult>> LookupAsync(string sha256, CancellationToken ct)
    {
        if (sha256.Length != 64 || !sha256.All(Uri.IsHexDigit)) throw new ArgumentException("Geçersiz SHA-256.");
        var res = new List<ReputationResult>();
        foreach (var p in Providers)
        {
            ct.ThrowIfCancellationRequested();
            res.Add(await p.LookupAsync(sha256, ct).ConfigureAwait(false));
        }
        return res;
    }
}
