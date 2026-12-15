# Crypton File Triage

> Şüpheli dosyaları açmadan / çalıştırmadan statik triyaj — PE, Office, PDF, ZIP, LNK, betik, ISO.

![Özet](docs/screenshot-ozet.png)

![Office](docs/screenshot-office.png)

![PE](docs/screenshot-pe.png)

**Yüksek / Orta / Düşük / Bilgi** risk kararı ve **Açma / Sandbox’ta aç / Açılabilir** önerisi. WPF / .NET 10, Türkçe arayüz.

## Öne çıkanlar

- Windows çalıştırılabilirleri, PDF, Office (OLE + OOXML), ZIP, RTF, LNK, js/vbs/hta/ps1/bat, ISO
- Makro / uzak şablon / şüpheli PDF eylemleri
- Hash + IOC dışa aktarma
- Telemetri yok; dosyalar çalıştırılmaz

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonFileTriage.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)
