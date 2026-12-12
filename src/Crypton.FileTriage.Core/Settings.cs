using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Crypton.FileTriage;

public sealed class AppSettings
{
    /// <summary>Çevrimiçi karma sorgusu; varsayılan olarak kapalıdır.</summary>
    public bool OnlineEnabled { get; set; }
    /// <summary>DPAPI (CurrentUser) ile şifrelenmiş anahtarlar, Base64.</summary>
    public Dictionary<string, string> ProtectedKeys { get; set; } = new();
}

/// <summary>Ayarlar %APPDATA%\CryptonFileTriage\settings.json içinde tutulur (CRYPTON_FT_DATA_DIR ile değiştirilebilir).
/// API anahtarları Windows DPAPI (CurrentUser) ile şifrelenir. İncelenen dosyalar ve sonuçlar diske yazılmaz.</summary>
[SupportedOSPlatform("windows")]
public sealed class SettingsStore
{
    public const string EnvVar = "CRYPTON_FT_DATA_DIR";
    public const string AbuseCh = "abusech", VirusTotal = "virustotal";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("CryptonFileTriage.ApiKeys.v1");
    public string Root { get; }
    public string FilePath => Path.Combine(Root, "settings.json");
    public AppSettings Settings { get; private set; } = new();

    public SettingsStore(string? root = null)
    {
        var env = Environment.GetEnvironmentVariable(EnvVar);
        Root = root ?? (string.IsNullOrWhiteSpace(env)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CryptonFileTriage")
            : env);
        Load();
    }

    public void Load()
    {
        try
        {
            Settings = File.Exists(FilePath) ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new() : new();
        }
        catch (JsonException)
        {
            Settings = new();
        }
    }

    public void Save()
    {
        Directory.CreateDirectory(Root);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(Settings, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, FilePath, overwrite: true);
    }

    public string? GetKey(string name)
    {
        if (!Settings.ProtectedKeys.TryGetValue(name, out var b64)) return null;
        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(b64), Entropy, DataProtectionScope.CurrentUser));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return null;
        }
    }

    public void SetKey(string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) { Settings.ProtectedKeys.Remove(name); return; }
        var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(value.Trim()), Entropy, DataProtectionScope.CurrentUser);
        Settings.ProtectedKeys[name] = Convert.ToBase64String(enc);
    }
}
