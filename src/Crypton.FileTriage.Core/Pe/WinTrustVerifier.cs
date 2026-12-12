using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace Crypton.FileTriage.Pe;

/// <summary>WinVerifyTrust ile Authenticode doğrulaması. Ağ üzerinden iptal denetimi yapılmaz (WTD_REVOKE_NONE, önbellek-only).</summary>
[SupportedOSPlatform("windows")]
public sealed class WinTrustVerifier : ISignatureVerifier
{
    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, IntPtr data);

    private const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_CHOICE_FILE = 1, WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000, WTD_DISABLE_MD2_MD4 = 0x2000;

    public SignatureInfo Verify(string path)
    {
        var file = new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = path };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        var pData = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
        try
        {
            Marshal.StructureToPtr(file, pFile, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = pFile,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
            };
            Marshal.StructureToPtr(data, pData, false);
            var hr = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, pData);
            data = Marshal.PtrToStructure<WinTrustData>(pData);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, pData, false);
            WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, pData);

            var signer = Signer(path);
            return (uint)hr switch
            {
                0 => new(SignatureState.Gecerli, "", signer),
                0x800B0100 => new(SignatureState.Imzasiz, "TRUST_E_NOSIGNATURE"),
                0x80096010 => new(SignatureState.Gecersiz, "TRUST_E_BAD_DIGEST: imzadan sonra dosya değiştirilmiş", signer),
                0x800B0109 => new(SignatureState.GuvenilmeyenKok, "CERT_E_UNTRUSTEDROOT", signer),
                0x800B0101 => new(SignatureState.GuvenilmeyenKok, "CERT_E_EXPIRED: sertifika süresi dolmuş", signer),
                0x800B010C => new(SignatureState.Gecersiz, "CERT_E_REVOKED: sertifika iptal edilmiş", signer),
                0x800B0111 => new(SignatureState.GuvenilmeyenKok, "TRUST_E_EXPLICIT_DISTRUST: açıkça güvenilmeyen", signer),
                0x80096004 or 0x80096019 => new(SignatureState.Gecersiz, $"İmza yapısı geçersiz (0x{hr:X8})", signer),
                _ => new(signer != null ? SignatureState.GuvenilmeyenKok : SignatureState.Hata, $"WinVerifyTrust 0x{hr:X8}", signer),
            };
        }
        catch (Exception ex)
        {
            return new(SignatureState.Hata, ex.Message);
        }
        finally
        {
            Marshal.FreeHGlobal(pData);
            Marshal.FreeHGlobal(pFile);
        }
    }

    private static string? Signer(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var c = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            return c.Subject;
        }
        catch
        {
            return null;
        }
    }
}
