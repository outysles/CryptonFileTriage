# Crypton File Triage

> Şüpheli dosyaları açmadan / çalıştırmadan statik triyaj — PE, Office, PDF, ZIP, LNK, betik, ISO.

![Crypton File Triage](docs/hero.jpg)

**Crypton File Triage**, şüpheli dosyaları **çevrimdışı ve salt statik** inceler: dosyayı asla çalıştırmaz veya tam olarak açmaz. **Yüksek / Orta / Düşük / Bilgi** risk kararı ve **Açma / Sandbox’ta aç / Açılabilir** önerisi verir. WPF / .NET 10, Türkçe arayüz.

## Öne çıkanlar

- **Çok format** — exe/dll/sys, PDF, Office (OLE + OOXML), ZIP, RTF, LNK, js/vbs/hta/ps1/bat, ISO
- **Derin sinyal** — makro, uzak şablon, şüpheli PDF eylemleri, iç içe arşiv
- **Hızlı karar** — gerekçeli bulgular; hash + IOC dışa aktarma
- **Güvenli varsayılan** — telemetri yok; dosyalar yürütülmez

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonFileTriage.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca yazılı yetkiniz olan sistemlerde veya size ait örneklerde kullanın. Araç savunma ve triyaj içindir; kötüye kullanım sorumluluğu kullanıcıya aittir.