# DNS cache: locale-bağımsız kaynak (MSFT_DNSClientCache)

Tarih: 17 Aralık 2026 · Durum: tasarım (kod yok) · Kapsam: `dns_scanner` (Windows) · Uygulanan skill: `collector-endpoint-safety`

> **[Gerçek]** = kodda, repo dokümanında veya Microsoft dokümanında gördüm. **[Çıkarım]** = yorum. **[Doğrula]** = koda girmeden önce lab'da teyit edilmeli.

## 1. Problem

- **[Gerçek]** `dns_scanner` yalnızca `ipconfig.exe /displaydns` çıktısını parse ediyor (`scanner_windows.go`). `Record Name`, `A (Host) Record` gibi etiketler İngilizce. Lokalize Windows'ta format guard (`displayDNSFieldLines`) devreye giriyor ve collector **görünür şekilde fail ediyor**. Bu dürüst bir davranış, ama o dilde DNS kapsamı sıfır (`docs/validation/locale-validation.md`).
- **[Gerçek]** Aynı doküman `MSFT_DNSClientCache` CIM sınıfını (`Get-DnsClientCache` bunun üzerinde çalışır) takip işi olarak gösteriyor ve şunu not ediyor: İngilizce test hostunda **non-elevated** oturum **sıfır kayıt** döndürdü. Yani boş sonuç ile erişilemeyen sonucu ayıran bir tasarım şart.
- **[Gerçek]** Bugün `ipconfig` başarıyla çalışıp sıfır isim dönerse collector `nil, nil` döner: başarılı ve finding yok.

## 2. Kaynak: `root/StandardCimv2:MSFT_DNSClientCache`

- Alanlar: `Entry`, `Name`, `Type` (sayısal kayıt tipi: 1=A, 5=CNAME, 28=AAAA), `Status` (sayısal; 0=başarılı), `Section`, `TimeToLive`, `DataLength`, `Data`. Sayısal alanlar ve DNS isimleri **lokalize değil**. Parser etiket metnine değil alan adlarına dayanır. **[Doğrula: Status için NXDOMAIN/negatif cache değerleri, Section değerleri]**
- Mevcudiyet: Windows 8 / Server 2012 ve sonrası. **[Doğrula: desteklenen en eski pilot OS'te sınıfın varlığı]**

### Çağırma yolu (karşılaştırma)

| Yol | Child process | Bağımlılık | Risk / not | Öneri |
|---|---|---|---|---|
| `powershell.exe` (System32 mutlak yol, `collectorutil.SystemCommand`) + `Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_DNSClientCache \| Select … \| ConvertTo-Json -Compress` | Var | Yok. `secconfig` zaten aynı deseni kullanıyor | Self-footprint: 4688 + 4104 (script block logging açıksa). Bizim `eventlog` collector'ımız PowerShell 4688'lerini sayıyor (bkz. §6) | **İlk sürüm** |
| Go'dan WMI/COM (ör. go-ole) | Yok | Yeni üçüncü taraf bağımlılık, cgo yok ama COM yaşam döngüsü yönetmek gerekir | Lisans/içerik onayı gerekir (`licensing-decision.md`) | Sonraki adım, ayrı karar |
| `DnsGetCacheDataTable` (dnsapi.dll) | Yok | Yok | **Belgelenmemiş** API, sürümler arası kırılabilir | Hayır |

Komut kuralları: yalnızca okuma yapan sorgular çalışır. `Clear-DnsClientCache` / `ipconfig /flushdns` **asla** çağrılmaz. `-NoProfile -NonInteractive` kullanılır. Kullanıcı girdisi komuta girmez. Ağ çağrısı yok. `ctx` iptali ve 20 sn timeout uygulanır; timeout **hata** sayılır, boş sonuç sayılmaz. Çıktı byte sınırı 8 MiB.

## 3. Elevated vs non-elevated

- **[Gerçek, tek gözlem]** Non-elevated oturumda CIM sorgusu 0 kayıt döndü. **[Doğrula]** Aynı hostta, aynı anda elevated ve non-elevated `Get-DnsClientCache` ile `ipconfig /displaydns` sayıları karşılaştırılmalı. Bunu en az iki OS sürümünde (Win11, Server 2022) ve bir lokalize VM'de yapmak gerekiyor.
- **[Çıkarım]** Gözlem tekrar ederse kural şu olur: **non-elevated CIM sonucu hiçbir zaman "boş cache" kanıtı değildir.**
- **[Gerçek]** Elevation durumu `cmd/corvus` tarafında `privilegeLevel()` ile belirleniyor ve rapora `Privilege` olarak yazılıyor. Tam Windows taraması elevated olmadan başlamıyor (`fullScanPreflight`); non-elevated çalışma yalnızca diagnostic `-modules` koşularında mümkün. Collector'a bu bilgi bugün **gitmiyor**: `core.Config`'te alan yok, `Assess` imzası `(results, contentReady, timedOut)`. Gereken değişiklik: `Config`'e privilege bilgisi eklemek (küçük bir core değişikliği, ayrı onay gerekir) ya da collector'ın token'ı kendisinin sorgulaması. Details'e `elevated: true|false` yazılır.

## 4. Boş cache ile erişilemeyen cache'i ayırmak

Karar tablosu (sırayla değerlendirilir):

| # | Durum | Sonuç | Status |
|---|---|---|---|
| 1 | PowerShell başlatılamadı, timeout oldu veya exit≠0 oldu (access denied, sınıf yok, `Invalid namespace`) | CIM kaynağı **unavailable**. Fallback'e geç (§5) | — |
| 2 | Çıktı JSON değil veya beklenen alanlar yok | Format hatası. Fallback'e geç, hata Details'e yazılır | — |
| 3 | Dnscache servisi çalışmıyor (SCM'den read-only durum sorgusu veya `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Start`) | **"Cache not available: DNS Client service not running"**. Boş değil, unavailable | Partial (material=true) |
| 4 | CIM 0 kayıt döndü **ve** non-elevated | Unverified empty | Partial (material=true) |
| 5 | CIM 0 kayıt döndü, elevated, servis çalışıyor | **Observed empty cache.** CONTEXT/Info finding: "resolver cache was empty at snapshot time". Uyarı: cache flush edilmiş olabilir (anti-forensics) ya da host yeni başlamış olabilir. Asla "temiz" anlamına gelmez | Success |
| 6 | CIM ≥1 kayıt | Normal sınıflandırma (`classifyDNSCache` aynen) | Success |

Ek çapraz kontrol: Durum 5'te `ipconfig` de çalıştırılabiliyorsa ve `displayDNSFieldLines(out) > 0` ise (yani ipconfig kayıt gösteriyor ama CIM boş), CIM güvenilmez kabul edilir. Bu durumda ipconfig sonucu kullanılır ve Details'e `source_discrepancy: cim_empty_ipconfig_nonempty` yazılır.

## 5. ipconfig fallback kalsın mı? → **Evet, ikincil kaynak olarak**

| Seçenek | Artı | Eksi |
|---|---|---|
| Kaldır | Tek kod yolu | Win7/2008R2'de ve CIM'in kırık olduğu hostlarda kapsam kaybı. Bugün İngilizce hostlarda çalışan yolu bilinmeyen bir yolla değiştirmek olur |
| **Kalsın: CIM birincil, ipconfig fallback** | Lokalize hostta CIM kapsam sağlar; CIM yoksa ipconfig ve mevcut locale guard dürüstçe fail eder | İki parser bakımı gerekir; hangi kaynağın kullanıldığı raporda görünmeli |
| ipconfig birincil, CIM fallback | Bugünkü davranış değişmez | Lokalize hostta önce bilinen bir hata yaşanır; mantık ters |

Kural: Her finding'e `source_command` yazılır (bugün `ipconfig.exe /displaydns` yazıyor). CIM için değer `powershell Get-CimInstance root/StandardCimv2 MSFT_DNSClientCache` olur. İki kaynak da başarısız olursa collector hata döner ve iki nedeni birlikte yazar.

## 6. Endpoint güvenliği kontrol listesi (`collector-endpoint-safety`)

- [x] Child process yalnızca `collectorutil.SystemCommand` ile, System32 kökü `GetSystemWindowsDirectory`'den gelir.
- [x] Salt okuma: Get-CimInstance; flush/clear yok.
- [x] Locale: sayısal `Type`/`Status` alanları ve JSON alan adları kullanılır; lokalize metin parse edilmez.
- [x] `ctx` ve timeout; timeout hata sayılır.
- [x] Endpoint kaynaklı path açılmıyor (DNS isimleri dosya yolu olarak kullanılmaz), `pathguard` gerekmez.
- [x] Coverage: unavailable, unverified-empty ve observed-empty ayrı sonuçlar (§4).
- [x] Gizlilik: DNS cache tarama geçmişidir. Bugünkü davranış korunur: yalnızca IOC/heuristic eşleşen isimler raporlanır, tam liste **raporlanmaz**. Sayılar raporlanır.
- [ ] **Self-footprint:** `powershell.exe` child'ı 4688 ve 4104 üretir. `eventlog` collector'ı bunu sonraki bir Corvus koşusunda "PowerShell process creation" CONTEXT olarak sayabilir (review item O6, doğrulanmadı). Komut satırına sabit bir işaret eklenmeli (ör. `-Command` başında `# corvus-dns-cache`) ve bu davranış dokümante edilmeli. Filtreleme ayrı bir karar konusu.

## 7. Test planı (kısa)

| # | Durum | Beklenen |
|---|---|---|
| 1 | CIM JSON fixture: A + AAAA + CNAME, IOC isim | Mevcut sınıflandırmayla aynı finding'ler; `source_command` = CIM |
| 2 | CIM exit≠0, ipconfig İngilizce çıktı | ipconfig sonucu; Details'te CIM hatası |
| 3 | CIM exit≠0, ipconfig lokalize çıktı | Hata; iki neden birlikte |
| 4 | CIM 0 kayıt, non-elevated | Partial, "unverified empty" |
| 5 | CIM 0 kayıt, elevated, servis çalışıyor | CONTEXT "empty at snapshot"; verdict değişmez |
| 6 | CIM 0 kayıt ama ipconfig kayıt gösteriyor | ipconfig kullanılır, `source_discrepancy` yazılır |
| 7 | Dnscache durmuş | Partial, "service not running" |
| 8 | Timeout ve ctx iptali | Hata/iptal; boş sonuç değil |
| 9 | JSON bozuk veya alan eksik | Format hatası, fallback |

Lab: Türkçe Windows VM'de elevated ve non-elevated oturumlarla #1–#7 tekrarlanır. Sonuç `locale-validation.md`'deki `dns_scanner` satırlarına işlenir.

## 8. Açık kararlar

1. İlk sürüm PowerShell üzerinden mi, yoksa doğrudan COM mu (bağımlılık onayı gerekir)?
2. Observed-empty CONTEXT finding'i raporda gösterilsin mi, yoksa yalnızca coverage satırına mı yazılsın?
3. Self-footprint işareti ve kendi izlerimizin filtrelenmesi (O6) bu işe mi bağlanacak, ayrı iş mi olacak?
