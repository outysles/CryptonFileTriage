using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.FileTriage;

public static class Entropy
{
    /// <summary>Shannon entropisi (bit/bayt, 0..8). 7.2 üzeri genellikle sıkıştırılmış veya şifrelenmiş veridir.</summary>
    public static double Shannon(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0;
        Span<long> counts = stackalloc long[256];
        foreach (var b in data) counts[b]++;
        double h = 0, n = data.Length;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = c / n;
            h -= p * Math.Log2(p);
        }
        return h;
    }

    public const double High = 7.2;
}

public static class Defang
{
    public static string Apply(IocType type, string v) => type switch
    {
        IocType.Url => DefangUrl(v),
        IocType.Domain or IocType.Ip => v.Replace(".", "[.]"),
        IocType.Email => v.Replace("@", "[@]").Replace(".", "[.]"),
        _ => v,
    };

    public static string DefangUrl(string url)
    {
        var s = Regex.Replace(url, @"^http", "hxxp", RegexOptions.IgnoreCase);
        s = Regex.Replace(s, @"^ftp", "fxp", RegexOptions.IgnoreCase);
        var i = s.IndexOf("://", StringComparison.Ordinal);
        var start = i < 0 ? 0 : i + 3;
        var end = s.IndexOfAny(new[] { '/', '?', '#' }, start);
        if (end < 0) end = s.Length;
        return s[..start] + s[start..end].Replace(".", "[.]") + s[end..];
    }
}

public static partial class StringExtractor
{
    public const int MinLength = 5;
    public const int MaxStrings = 20000;

    /// <summary>Şüpheli kabul edilen Windows API adları (enjeksiyon, indirme, kalıcılık, şifreleme, kanca).</summary>
    public static readonly string[] SuspiciousApis =
    {
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
        "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "ResumeThread",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "OpenProcess", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
        "GetProcAddress", "LdrLoadDll", "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "CreateProcessA", "CreateProcessW",
        "URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToFile", "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
        "InternetReadFile", "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WinHttpSendRequest", "CryptEncrypt", "CryptDecrypt",
        "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW", "BCryptEncrypt", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
        "RegCreateKeyExW", "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState", "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "AdjustTokenPrivileges", "CreateServiceA", "CreateServiceW",
        "StartServiceA", "StartServiceW", "MiniDumpWriteDump", "CreateToolhelp32Snapshot", "Process32First", "Process32FirstW",
        "Process32Next", "Process32NextW", "SetFileAttributesA", "SetFileAttributesW", "DeleteShadowCopies",
    };

    private static readonly HashSet<string> ApiSet = new(SuspiciousApis, StringComparer.Ordinal);

    [GeneratedRegex(@"\b(?:https?|ftp)://[^\s""'<>`{}|\\^\x00-\x1F]{3,2000}", RegexOptions.IgnoreCase)]
    private static partial Regex UrlRx();
    [GeneratedRegex(@"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")]
    private static partial Regex IpRx();
    [GeneratedRegex(@"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b")]
    private static partial Regex EmailRx();
    [GeneratedRegex(@"(?:\b[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\|%(?:APPDATA|TEMP|TMP|USERPROFILE|PROGRAMDATA|LOCALAPPDATA|WINDIR|SYSTEMROOT)%)", RegexOptions.IgnoreCase)]
    private static partial Regex PathRx();
    [GeneratedRegex(@"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKCR)\\|\\CurrentVersion\\Run", RegexOptions.IgnoreCase)]
    private static partial Regex RegRx();
    [GeneratedRegex(@"^[A-Za-z0-9+/]{40,}={0,2}$")]
    private static partial Regex B64Rx();

    public static IEnumerable<(Regex rx, IocType type)> Patterns => new[] { (UrlRx(), IocType.Url), (IpRx(), IocType.Ip), (EmailRx(), IocType.Email) };

    public static List<ExtractedString> Extract(ReadOnlySpan<byte> data, int max = MaxStrings)
    {
        var list = new List<(long, string, bool)>();
        var sb = new StringBuilder();
        // ASCII
        long start = 0;
        for (var i = 0; i <= data.Length && list.Count < max; i++)
        {
            var b = i < data.Length ? data[i] : (byte)0;
            if (b is >= 0x20 and < 0x7F || b == 0x09)
            {
                if (sb.Length == 0) start = i;
                if (sb.Length < 4096) sb.Append((char)b);
            }
            else
            {
                if (sb.Length >= MinLength) list.Add((start, sb.ToString(), false));
                sb.Clear();
            }
        }
        // UTF-16LE (yalnızca ASCII aralığı)
        sb.Clear();
        for (var i = 0; i + 1 <= data.Length && list.Count < max; i += 2)
        {
            var ok = i + 1 < data.Length && data[i + 1] == 0 && (data[i] is >= 0x20 and < 0x7F || data[i] == 0x09);
            if (ok)
            {
                if (sb.Length == 0) start = i;
                if (sb.Length < 4096) sb.Append((char)data[i]);
            }
            else
            {
                if (sb.Length >= MinLength) list.Add((start, sb.ToString(), true));
                sb.Clear();
                // Hizasız UTF-16 dizeleri kaçırmamak için tek bayt kaydır
                if (i + 2 < data.Length && data[i + 1] != 0 && data[i + 2] == 0 && i % 2 == 0) i -= 1;
            }
        }
        return list.OrderBy(x => x.Item1).Select(x => new ExtractedString(x.Item1, x.Item2, Classify(x.Item2), x.Item3)).ToList();
    }

    public static StringKind Classify(string s)
    {
        if (UrlRx().IsMatch(s)) return StringKind.Url;
        if (ApiSet.Contains(s.Trim())) return StringKind.Api;
        if (IpRx().IsMatch(s) && IsPlausibleIp(IpRx().Match(s).Value)) return StringKind.Ip;
        if (RegRx().IsMatch(s)) return StringKind.Kayit;
        if (EmailRx().IsMatch(s)) return StringKind.Eposta;
        if (PathRx().IsMatch(s)) return StringKind.Yol;
        if (s.Length >= 40 && B64Rx().IsMatch(s.Trim()) && s.Any(char.IsDigit) && s.Any(char.IsUpper) && s.Any(char.IsLower)) return StringKind.Base64;
        return StringKind.Metin;
    }

    public static bool IsPlausibleIp(string ip) =>
        IPAddress.TryParse(ip, out var a) && !ip.StartsWith("0.") && ip != "255.255.255.255" && !ip.EndsWith(".0.0") && !ip.StartsWith("1.0.0.") && !ip.StartsWith("2.0.0.");

    public static bool IsPrivateIp(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false;
        var b = a.GetAddressBytes();
        if (b.Length != 4) return false;
        return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
    }

    /// <summary>Metinden IOC çıkarır (URL, alan adı, IP, e-posta). Yinelenenler atılır.</summary>
    public static List<Ioc> Iocs(IEnumerable<string> texts, string source, int max = 2000)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var res = new List<Ioc>();
        void Add(IocType t, string v)
        {
            if (res.Count < max && seen.Add(t + "|" + v)) res.Add(new(t, v, source));
        }
        foreach (var t in texts)
        {
            foreach (Match m in UrlRx().Matches(t))
            {
                var u = m.Value.TrimEnd('.', ',', ')', ';', ']', '\'');
                Add(IocType.Url, u);
                if (Uri.TryCreate(u, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
                    Add(IPAddress.TryParse(uri.Host, out _) ? IocType.Ip : IocType.Domain, uri.Host.ToLowerInvariant());
            }
            foreach (Match m in IpRx().Matches(t))
                if (IsPlausibleIp(m.Value) && !IsVersionLike(t, m)) Add(IocType.Ip, m.Value);
            foreach (Match m in EmailRx().Matches(t))
                Add(IocType.Email, m.Value);
        }
        return res;
    }

    private static bool IsVersionLike(string t, Match m)
    {
        var before = m.Index > 0 ? t[m.Index - 1] : ' ';
        return before is 'v' or 'V';
    }

    public static bool IsBase64Blob(string s) => s.Length >= 40 && B64Rx().IsMatch(s.Trim());
}
