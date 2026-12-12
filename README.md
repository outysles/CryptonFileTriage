# Crypton File Triage

Şüpheli dosyaları **açmadan ve çalıştırmadan** statik olarak inceleyen Windows masaüstü uygulaması. Windows çalıştırılabilirleri (exe/dll/sys/scr), PDF, Office (eski OLE doc/xls/ppt ve OOXML docx/xlsm/pptm…), ZIP, RTF, LNK, betikler (js/vbs/hta/ps1/bat) ve ISO dosyalarını inceler; **Yüksek / Orta / Düşük / Bilgi** risk kararı ve **Açma / Sandbox'ta aç / Açılabilir** önerisi verir.

![Ekran görüntüsü](docs/screenshot-ozet.png)

## Özellikler

- Gerçek tür tespiti (sihirli baytlar) ve uzantı uyuşmazlığı, çift uzantı, RLO; SHA-256/SHA-1/MD5; entropi
- PE: başlıklar, bölümler (entropi, RWX), içe/dışa aktarımlar, şüpheli API desenleri, overlay, Rich, TLS, kaynaklarda gömülü PE, paketleyici izleri, Authenticode (WinVerifyTrust), .NET meta verisi (yüklemeden)
- PDF: riskli anahtar sözcük sayıları (FlateDecode akışlarının içi dahil), URL'ler, artımlı güncellemeler
- Office: VBA modülleri ve kaynak metni (MS-OVBA açma), otomatik makrolar, uzak şablon enjeksiyonu, harici OLE, DDE, ActiveX, gömülü nesneler, Excel 4.0 (XLM) makroları, şifreleme
- Betik / LNK / ZIP / ISO / RTF incelemesi, PowerShell -EncodedCommand çözme
- Dizeler (URL, IP, API, yol, Base64 vurgulama), IOC (etkisiz + ham), CSV (formül enjeksiyonuna karşı korumalı) ve Markdown rapor
- İsteğe bağlı MalwareBazaar / VirusTotal karma sorgusu (varsayılan kapalı, yalnızca karma gönderilir, anahtarlar DPAPI ile şifreli)

Ayrıntılar ve sınırlamalar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Derleme

Gereksinim: .NET 10 SDK (`%LOCALAPPDATA%\Microsoft\dotnet`).

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1     # test + dist\CryptonFileTriage.exe (tek dosya, self-contained)
powershell -ExecutionPolicy Bypass -File .\release.ps1 "Notlar"   # derle, gönder, GitHub sürümü oluştur
powershell -STA -ExecutionPolicy Bypass -File assets\make-icon.ps1   # logo-drawing.xaml → app.ico
```

## Proje yapısı

- `src/Crypton.FileTriage.Core` — analiz motoru (PE, PDF, OLE/CFB, VBA, OOXML, ZIP/ISO, LNK, RTF, betik, karar, dışa aktarma, itibar)
- `src/CryptonFileTriage` — WPF/MVVM arayüz
- `tests/Crypton.FileTriage.Tests` — xUnit testleri; tüm örnekler kodla üretilen **sentetik** verilerdir (gerçek zararlı yok)

## Güvenlik notu

Testlerdeki makro/DDE anahtar sözcükleri antivirüs imzalarına takılmamak için çalışma anında birleştirilir. Uygulama hiçbir koşulda incelenen dosyayı çalıştırmaz; yine de gerçek zararlı örnekleri yalnızca yalıtılmış bir analiz makinesinde inceleyin.
