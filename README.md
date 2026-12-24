<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton File Triage" width="100%">
</p>

# Crypton File Triage

> Şüpheli dosyalarda açmadan, çalıştırmadan statik triyaj

Crypton File Triage, şüpheli dosyaları çalıştırmadan, açmadan ve diske çıkarmadan yalnızca baytlarını okuyarak inceler; gerekçeli bulgularla Yüksek / Orta / Düşük / Bilgi kararı ve "Açma / Sandbox'ta aç / Açılabilir" önerisi verir.

## Öne çıkanlar

- **Gerçek tür tespiti** (sihirli baytlar) ve uzantı uyuşmazlığı; çift uzantı, RLO ve gizlenmiş uzantı hileleri
- **PE:** bölümler, entropi, TLS, overlay, paketleyici izleri, şüpheli içe aktarım desenleri, çevrimdışı Authenticode
- **PDF:** JavaScript, OpenAction/AA, Launch, gömülü dosya, gizlenmiş adlar; **Office:** VBA ve otomatik makrolar, uzak şablon, DDE, XLM
- **RTF, LNK ve betikler:** Equation.3, kısayol hileleri, `-EncodedCommand` çözümü, LOLBin'ler
- **ZIP / ISO içerik listesi** bellekte, çıkarmadan; sıkıştırma bombası ve yol geçişi tespiti
- **SHA-256 / SHA-1 / MD5,** etkisizleştirilmiş IOC'ler; Markdown rapor ve bulgular CSV

## Komut satırı

```text
CryptonFileTriage.exe <dosya> [dosya2 ...]
```

Dosya argümanla, sürükle-bırakla veya isteğe bağlı Explorer sağ tık menüsünden açılabilir.

## Güvenlik ve sınırlar

- Dosyalar yalnızca okunur; çalıştırma, Assembly.Load veya LoadLibrary yok
- Arşiv ve Office içeriği bellekte açılır, diske çıkarılmaz; ağ kodu yok
- "Kopyayı kaydet" yalnızca "Riskleri anladım" onayıyla çalışır

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonFileTriage.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
