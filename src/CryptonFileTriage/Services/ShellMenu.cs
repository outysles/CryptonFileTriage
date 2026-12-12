using Microsoft.Win32;

namespace Crypton.FileTriage.App.Services;

/// <summary>Gezginde tüm dosyalar için "File Triage ile incele" sağ tık komutu (yalnızca geçerli kullanıcı, HKCU; yönetici gerekmez).
/// Komut dosyayı yalnızca uygulamaya argüman olarak verir; dosya açılmaz.</summary>
public static class ShellMenu
{
    private const string Key = @"Software\Classes\*\shell\CryptonFileTriage";

    private static string Exe => Environment.ProcessPath ?? "";

    public static bool IsRegistered
    {
        get
        {
            using var k = Registry.CurrentUser.OpenSubKey(Key + @"\command");
            return k?.GetValue(null) is string cmd && cmd.Contains(Exe, StringComparison.OrdinalIgnoreCase);
        }
    }

    public static void Register()
    {
        using var k = Registry.CurrentUser.CreateSubKey(Key);
        k.SetValue(null, "File Triage ile incele");
        k.SetValue("Icon", $"\"{Exe}\",0");
        using var c = k.CreateSubKey("command");
        c.SetValue(null, $"\"{Exe}\" \"%1\"");
    }

    public static void Unregister() => Registry.CurrentUser.DeleteSubKeyTree(Key, throwOnMissingSubKey: false);
}
