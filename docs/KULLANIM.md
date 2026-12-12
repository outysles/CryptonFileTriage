# Crypton File Triage — Kullanım Kılavuzu

Crypton File Triage, şüpheli bir dosyayı **açmadan ve çalıştırmadan** statik olarak inceler ve açıp açmamanız konusunda bir risk kararı verir.

## Temel güvenlik ilkeleri

- Dosya **asla çalıştırılmaz, görüntülenmez (render edilmez) ve otomatik açılmaz**. Yalnızca baytları okunur.
- Arşiv ve Office içerikleri **diske çıkarılmaz**; bellekte okunur.
- .NET dosyaları yüklenmez (Assembly.Load yok); yalnızca meta veri okunur.
- Varsayılan olarak **ağ bağlantısı yoktur**. Çevrimiçi sorgu yalnızca Ayarlar'dan açılırsa ve "Karmayı sorgula" düğmesine basıp onay verirseniz yapılır; yalnızca **SHA-256 karması** gönderilir.
- İnceleme geçmişi yalnızca bellekte tutulur; uygulama kapanınca silinir.

## Dosya inceleme

1. Dosyayı sol taraftaki bırakma alanına sürükleyin veya **Aç…** ile seçin (birden çok dosya seçilebilir).
2. Sağdaki sekmeler doldurulur:
   - **Özet:** Karar (Yüksek / Orta / Düşük / Bilgi), puan, öneri (**Açma / Sandbox'ta aç / Açılabilir**) ve ağırlıklı gerekçeler.
   - **Dosya:** Gerçek tür (sihirli baytlar) ve uzantı uyumu, boyut, entropi, SHA-256 / SHA-1 / MD5, dijital imza.
   - **PE / PDF / Office / Arşiv / Betik / LNK / RTF / Disk imajı:** Dosya türüne göre yapı ayrıntıları (sekme adı türe göre değişir).
   - **Dizeler:** ASCII ve UTF-16 dizeler; URL, IP, şüpheli API, dosya yolu, kayıt defteri ve Base64 dizeleri vurgulanır. Filtre kutusu ve "Yalnızca işaretliler" seçeneği vardır.
   - **IOC:** URL, alan adı, IP, e-posta ve karmalar; etkisiz (defanged) ve ham olarak kopyalanabilir veya CSV olarak kaydedilebilir.
   - **İtibar:** İsteğe bağlı MalwareBazaar / VirusTotal karma sorgusu.

## Karar ve öneri

| Karar | Anlamı | Öneri |
|---|---|---|
| Yüksek | En az bir yüksek önemli gösterge (ör. otomatik makro, şablon enjeksiyonu, enjeksiyon API deseni, çift uzantı) veya en az 4 orta gösterge | Açma |
| Orta | Orta önemli gösterge (ör. paketleyici, şifreli belge, gömülü nesne) veya puan ≥ 25 | Sandbox'ta aç |
| Düşük | Yalnızca düşük önemli dikkat noktaları | Açılabilir (çalıştırılabilir ve imzasız ise Sandbox'ta aç) |
| Bilgi | Risk göstergesi bulunamadı | Açılabilir |

Ağırlıklar: yüksek 40, orta 15, düşük 5 puan. "Risk göstergesi bulunamadı" ifadesi **dosyanın zararsız olduğu anlamına gelmez**; dinamik analiz için sandbox gerekir.

## Neler incelenir?

- **Genel:** Gerçek tür ile uzantı uyuşmazlığı, çift uzantı (`fatura.pdf.exe`), RLO karakteri, uzantıyı gizleyen boşluklar, yüksek entropi, 100 MB boyut sınırı.
- **PE (exe/dll/sys/scr):** Mimari, .NET/yerel, derleme zamanı, alt sistem, bölümler (boyut, entropi, RWX, alışılmadık adlar), içe aktarımlar ve şüpheli API'ler (VirtualAlloc, WriteProcessMemory, CreateRemoteThread, URLDownloadToFile, SetWindowsHookEx…), dışa aktarımlar, overlay, Rich başlığı, TLS geri çağırmaları, kaynaklarda gömülü PE, paketleyici izleri (UPX, MPRESS, VMProtect…), Authenticode imzası (WinVerifyTrust, çevrimdışı), .NET için şüpheli yönetilen çağrılar ve P/Invoke.
- **PDF:** /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /URI, /GoToR, /AcroForm, /RichMedia, /XFA, /Encrypt, /ObjStm sayıları; #xx ile gizlenmiş adlar; FlateDecode akışlarının içi (toplam 32 MB sınırı); artımlı güncellemeler; bağlantılar.
- **Office OOXML (docx/docm/xlsx/xlsm/pptx/pptm…):** vbaProject.bin ve VBA modülleri (kaynak metni), otomatik çalışma (AutoOpen, Document_Open, Workbook_Open…), Shell / CreateObject / WScript / PowerShell / indirme anahtar sözcükleri, harici ilişkiler (uzak şablon enjeksiyonu, harici OLE nesnesi, uzak resim), DDE alanları, gömülü nesneler, ActiveX, Excel 4.0 makro sayfaları.
- **Eski Office (doc/xls/ppt):** OLE bileşik dosya ayrıştırma, VBA depoları, Excel 4.0 (XLM) makro sayfaları ve gizlilik durumu, Auto_Open adı, şifreleme, Denklem Düzenleyicisi nesnesi, DDE.
- **Betikler (js/vbs/hta/ps1/bat…):** İçerik yalnızca metin olarak gösterilir; PowerShell -EncodedCommand çözülür; Base64 blokları, karakter kodu dizileri, eval/IEX, indirme komutları, LOLBin'ler.
- **LNK:** Hedef, argümanlar, çalışma klasörü, simge; sistem araçlarını (powershell, mshta, cmd…) çalıştıran kısayollar.
- **ZIP / ISO:** İçerik listesi (çıkarmadan), şifreli girdiler, riskli türler, çift uzantı, yol geçişi, iç içe arşivler, uzantısı gizlenmiş PE.
- **RTF:** \objupdate, gömülü OLE, Equation.3, uzak şablon, DDE.

## Dışa aktarma

- **Rapor (Markdown):** Karar, bulgular, yapı tabloları ve etkisiz IOC listesi.
- **Bulgular (CSV)** ve **IOC (CSV)**: Excel'de açılabilir (UTF-8 BOM, `;` ayırıcı). `= + - @` ile başlayan hücrelerin başına `'` eklenerek formül enjeksiyonu önlenir.
- **Kaydet…:** Dosyanın birebir kopyasını kaydeder. Onay kutusu işaretlenmeden etkinleşmez; kopya da özgün dosya kadar tehlikelidir.

## Çevrimiçi itibar (isteğe bağlı)

1. **Ayarlar** → "Çevrimiçi karma itibar sorgusunu etkinleştir".
2. abuse.ch Auth-Key (MalwareBazaar, ücretsiz: auth.abuse.ch) ve/veya VirusTotal API anahtarı girin. Anahtarlar Windows DPAPI (CurrentUser) ile şifrelenerek `%APPDATA%\CryptonFileTriage\settings.json` içinde saklanır.
3. **İtibar** sekmesinde **Karmayı sorgula**. "Kayıt yok" sonucu dosyanın zararsız olduğunu göstermez; hedefli saldırılarda kullanılan dosyalar genellikle hiçbir veritabanında yoktur.

## Sınırlamalar

- Yalnızca statik inceleme yapılır; dinamik analiz / sandbox yoktur. Çalışma anında indirilen veya çözülen yükler görünmez.
- Paketlenmiş, şifrelenmiş veya parola korumalı içerik (UPX vb., şifreli ZIP, parola korumalı Office) statik olarak incelenemez; yalnızca bu durum raporlanır.
- Eski Office ayrıştırıcısı asgaridir: PowerPoint 97-2003 VBA modülleri çıkarılmaz (yalnızca varlığı tespit edilir), BIFF içindeki XLM formülleri çözülmez, VBA p-code çözümlemesi yoktur (kaynak silinmişse "VBA stomping" olarak uyarılır).
- PDF incelemesi anahtar sözcük tabanlıdır; yalnızca FlateDecode akışları açılır (diğer filtreler ve şifreli PDF akışları açılmaz).
- RAR, 7z, CAB, GZIP içerikleri listelenmez; ISO'da yalnızca ISO 9660 adları (Joliet/UDF değil) okunur; IMG/VHD listelenmez.
- Authenticode doğrulaması çevrimdışıdır (iptal listesi denetlenmez). Geçerli imza zararsızlık garantisi değildir.
- 100 MB'tan büyük dosyalar incelenmez.
