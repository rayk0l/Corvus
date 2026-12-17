# NemesIIS (CVE-2026-142748) → Corvus: kapsam, boşluklar, IIS collector tasarımı

Tarih: 17 Aralık 2026 · Durum: tasarım (kod yok) · Repo okuması: `C:\Users\BurakAkgul\Desktop\corvus` çalışma ağacı, 17 Ara

> Okuma kuralı: **[Gerçek]** = kaynakta/kodda gördüm. **[Çıkarım]** = benim yorumum. **[Doğrula]** = lab'da ya da resmi kaynakta teyit edilmeden koda girmemeli.

---

## 0. TL;DR

- Corvus bugün NemesIIS'e karşı **neredeyse kör**. Kodun hiçbir yerinde IIS, `w3wp`, `inetpub` ya da `ASP.NET` geçmiyor. Mevcut collector'lar yalnızca post-exploitation'ın birkaç generic parçasını, o da çoğunlukla ANOMALY olarak yakalıyor.
- En değerli offline artifact IIS logu **değil**: **Temporary ASP.NET Files** altındaki `.compiled` / `App_Web_*.dll` kayıtları. Log saldırı *girişimini* gösterir. Compile artefaktı ise payload'un **derleyiciye ulaştığını** gösterir. Bunu FORENSIC_TRACE yapıyoruz.
- Repo okurken iki bağımsız bug çıktı. NemesIIS'ten bağımsız olarak düzeltilmeleri gerekiyor:
  1. `filescan.targetExtensions` listesinde `.aspx/.ashx/.asp/.php` yok. Bu yüzden sigpack'teki `WEBSHELL_ASPX` ve `WEBSHELL_PHP` imzaları **hiç çalışmıyor** (ölü içerik).
  2. `schedtask.analyse`: action'ı imzasız, LOLBin olmayan ve argümanı pattern'e uymayan bir task **hiç finding üretmiyor**. `\Microsoft\Windows\...` altına saklanan task'lar ayrıca gevşek muamele görüyor. Unit42'nin `\Microsoft\Windows\DeviceHealth\D<ID>` task'ı tam olarak bu boşluğa düşer.
- Koordinatör notunda bir düzeltme var: "fix = 10 Aralık OOB .NET update" ifadesi kaynaklarla tam uyuşmuyor. Ayrıntısı 1. bölümde.

---

## 1. Zafiyet özeti (birincil kaynaklardan)

| Konu | Bulgu | Kaynak |
|---|---|---|
| Ne | IIS'te ASP.NET (.NET Framework 3.5 / 4.x) üzerinde kimlik doğrulamasız RCE, CVSS 9.8. ASP.NET Core ve .NET 5+ etkilenmiyor. | Datadog, Bitdefender, Unit42 |
| Kök neden zinciri | (1) cookieless session URL rewriter'da `..?` sonrası query offset'i kayıyor. (2) `UseLegacyPathHandling`, targetFramework < 4.6.2 iken `...` segmentini parent traversal'a çeviriyor. (3) `Request.Path` ile `FilePath` ayrışıyor. (4) VB code-gen, dosya adını `#ExternalSource` içine escape etmeden yazıyor; Unicode tırnak (U+201C/U+201D/U+FF02) ve satır ayırıcı (U+2028/U+2029) kaynak koddan kaçış sağlıyor. Hedef olarak WinSxS altındaki `Language` direktifi olmayan bir `.aspx` (default VB) kullanılıyor. | SLCyber writeup, Datadog |
| Önemli detay | Kod, path check exception fırlatmadan önce çalışabiliyor. **HTTP 500 dönmesi başarısızlık anlamına gelmez.** | Datadog, Unit42 |
| Yama | **8 Aralık 2026 .NET Framework güvenlik güncellemesi** NemesIIS'i kapatıyor. **10 Aralık OOB Windows/IIS güncellemesi** ayrı bir CVE için (CVE-2026-105519, Forms auth erişim kuralı bypass'ı). Datadog 10 Aralık'ın 8 Aralık'ı supersede ettiğini söylüyor; Bitdefender ve Unit42 ikisinin de gerektiğini söylüyor. → **[Doğrula: MSRC]** Pratik öneri: ikisi de kurulacak, ardından **tam reboot** (iisreset yetmez, worker eski kodu bellekte tutuyor). | Datadog, Bitdefender, Unit42, Arctic Wolf |
| Düzeltilmiş build'ler | 4.6.2–4.7.2 → 4.7.4152.0 · 4.8 → 4.8.4813.0 · 4.8.1 → 4.8.9366.0 · 3.5 → 2.0.50727.8990/.9077/.9192 (Windows sürümüne göre). Bu numaranın hangi dosyanın version'ı olduğu belirtilmemiş. **[Doğrula: yamalı bir hostta `System.Web.dll` FileVersion'a bak]** | Arctic Wolf (MSRC kaydını aktarıyor) |
| Exploitation | 8 Aralık ~23:22 UTC'de başladı, 9 Aralık'ta kitleselleşti. Görülen payload'lar: miner (XMRig), ransomware (Mallox, Sorry), Go/Rust/Nim implant'lar, machineKey hırsızlığı (child process **üretmeden**, reflection ile). | Arctic Wolf, Unit42, Wiz |

Kaynaklar: [Datadog](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/) · [SLCyber writeup](https://www.slcyber.io/research/nemesiis-writeup) · [Unit42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) · [Wiz](https://www.wiz.io/blog/nemesiis-aftermath-agentless-post-exploitation) · [Bitdefender](https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748) · [Arctic Wolf](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/) · [MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748). NVD sayfası bu oturumda içerik döndürmedi. watchTowr'da NemesIIS yazısı bulamadım; teknik writeup SLCyber'a ait.

**Kritik çıkarım [Çıkarım]:** machineKey hırsızlığı child process üretmeden yapılabiliyor. Yani "w3wp → cmd yok" sonucu "temiz" anlamına gelmez. Rapor bunu açıkça yazmalı.

---

## 2. Mevcut kapsam: ne yakalanıyor, hangi sınıfta

Verdict matematiği (`core/verdict.go`) hatırlatma:
- CONFIRMED Critical ≥90 → COMPROMISED
- MALICIOUS_BEHAVIOR Critical ≥90 → LIKELY
- FORENSIC_TRACE High/Critical ≥75 → **en fazla SUSPICIOUS**
- ANOMALY / POSTURE / CONTEXT verdict'i hareket ettiremez.

| IOC / davranış | Bugün Corvus | Sınıf | Not |
|---|---|---|---|
| IIS log exploit pattern'leri | ❌ | — | IIS collector yok |
| Temporary ASP.NET Files compile artefaktı | ❌ | — | `filescan.skipDirNames` içinde `microsoft.net` var; full-disk taramada bile atlanıyor |
| w3wp → cmd/powershell/whoami/certutil… (geçmiş) | ❌ | — | `process_creation_windows.go` 4688'de yalnızca PowerShell image'ına bakıyor, `ParentProcessName`'i hiç okumuyor |
| w3wp → shell (şu an çalışan) | ❌ | — | `process` scanner parent ilişkisine bakmıyor |
| `certutil -urlcache/-decode`, `cmd /c powershell` (canlı) | ✅ kısmi | ANOMALY/65 | Parent fark etmeksizin cmdline pattern'i |
| `C:\Windows\Temp\svchost.exe` | ❌ | — | Varsayılan kökler: profiller + `C:\ProgramData`. `C:\Windows\Temp` yok. "System32 dışında svchost" kontrolü de yok |
| `C:\ProgramData\windows-check-tools.exe`, `winsvc.exe` | ⚠️ | hash eşleşirse CONFIRMED, yoksa heuristik ANOMALY | ProgramData taranıyor; hash'in sigpack'te olması gerekir |
| `watchdog.vbs` | ⚠️ | ANOMALY/55 | Yalnızca taranan bir kökteyse ve string imzası tutarsa |
| Run değeri `GoogleUpdeter` / `WinNetCacheSvc` | ❌ çoğunlukla | — | `persistence` yalnızca regex'e bakıyor (enc/IEX/download/Temp). ProgramData'daki düz bir exe yolu **finding üretmez**; Temp yolu MEDIUM ANOMALY olur |
| Task `WinNetCacheSvc`, `\Microsoft\Windows\DeviceHealth\D<ID>` | ❌ | — | Yukarıdaki schedtask bug'ı |
| SweetPotato | ✅ kısmi | ANOMALY/60–65 | Prefetch/BAM/UserAssist/MUICache isim eşleşmesi. **Server SKU'larda Prefetch varsayılan kapalı olabilir [Doğrula: `EnablePrefetcher`]** |
| XMRig / `WinRing0x64.sys` | ⚠️ | ANOMALY/55 | `CRYPTOMINER_01` imzası yalnızca .exe/.dll/.bat/.cmd/.ps1 için. `.sys` ve isim listesinde xmrig yok. Unit42'nin `iisexpress_worker.exe`'si ASPNET_Cache altında, yani atlanan dizinde |
| `webshell.asp`, `ant.aspx`, `defauIt.aspx` | ❌ | — | `.aspx/.asp` uzantıları taranmıyor ve inetpub kök değil. `WEBSHELL_ASPX` imzası ölü |
| Defender exclusion eklenmesi | ❌ | — | `secconfig` yalnızca 3 `Disable*` bayrağına bakıyor |
| Yeni hesap (`nmsadm`, `svc_iis*`) | ✅ kısmi | CONTEXT | 4720/4732 → CONTEXT. Doğru sınıf, ama isim/zaman bağlamı yok |
| Yama durumu | ❌ | — | `vulnerability_scanner` deferred |

**Özet:** Gerçek bir NemesIIS vakasında Corvus'un tek başına verdict'i hareket ettirebileceği yol, bir payload hash'inin `bad_hashes`'ta olması. O da yalnızca ProgramData/profil köklerine düşen dosyalar için geçerli. Diğer her şey en fazla ANOMALY.

---

## 3. Tasarım: `iis_scanner` (Windows, offline, read-only)

### 3.1 Uygulanabilirlik ve kapsam görünürlüğü

- IIS yüklü değilse (W3SVC servis anahtarı ve `%windir%\System32\inetsrv\config\applicationHost.config` ikisi de yoksa) sonuç `StatusUnsupported` ve "not applicable" olur. **"Temiz" olarak raporlanmaz.**
- IIS var ama log okunamıyor, log dizini boş ya da pencere loglarla kapsanmıyor → `PartialCoverageError`. Missing coverage asla negatif sonuca dönüşmez (AGENTS.md kuralı).
- Hangi kaynağın okunduğu, okunamadığı ve neden okunamadığı `Details` içinde sayılarla tutulur.

### 3.2 Konfigürasyon (sabit 1 saat yok)

```
--iis-window       30d                 # scan zamanından geriye bakış (log + dosya mtime)
--iis-buckets      1h,24h,7d,30d       # rapordaki zaman dağılımı; kullanıcı değiştirebilir
--iis-max-bytes    512MiB              # toplam log okuma bütçesi; aşılırsa partial
--iis-since        2026-12-08T00:00Z   # opsiyonel mutlak alt sınır (kampanya başlangıcı)
```
Pencere hep scan zamanına göre hesaplanır. Etkin pencere (`window_start`, `window_end`) her finding'e yazılır.

### 3.3 Kaynaklar ve sinyaller

Her satır **Observed Fact → Interpretation → Confidence → Implication** sırasıyla okunur.

#### S1. IIS W3C logları (`u_ex*.log`): exploit *girişimi*

- **Nereden:** `applicationHost.config` → `system.applicationHost/sites/siteDefaults/logFile@directory` ve site bazlı override. Default: `%SystemDrive%\inetpub\logs\LogFiles\W3SVC<id>\`. Opsiyonel olarak `%windir%\System32\LogFiles\HTTPERR\httperr*.log` (HTTP.sys'in IIS'e ulaşmadan reddettiği istekler burada görünür).
- **Nasıl:** Önce dosya adındaki tarihle (`u_exYYMMDD`) pencere dışı dosyalar elenir. Sonra satırlar stream olarak, bütçeli okunur. `#Fields:` başlığından alan sırası çıkarılır (sabit varsayılmaz). Satırdaki tarih UTC kabul edilir (W3C varsayılanı); `localTimeRollover` gibi ayarlar okunur.
- **Pattern'ler (cs-uri-stem + cs-uri-query):**
  - P1: Unicode tırnak (U+201C, U+201D, U+FF02) **ve** satır ayırıcı (U+2028, U+2029) aynı istekte
  - P2: cookieless token `/(S(…))/` ya da `/(X(…))/`, ardından `..?`
  - P3: `WinSxS` + `.aspx` referansı
  - P4: 150–260+ karakterlik path, `.../` / `..../` / `..%20/` segmentleriyle
  - ⚠️ **Encoding tuzağı [Doğrula]:** IIS `logInUTF8=true` (varsayılan) ile non-ASCII karakterleri yüzde-kodlu değil **ham UTF-8 byte** olarak yazabilir; boşluk `+` olur. Matcher hem `%E2%80%A8` hem de ham `E2 80 A8` byte formunu tanımalı. Lab'da gerçek bir log satırıyla teyit edilmeden kural bitti sayılmaz.
- **Finding:**
  - Fact: "N istek P1/P2/P3 şekline uyuyor; status dağılımı; kaynak IP sayısı; ilk ve son zaman; bucket kırılımı"
  - Interpretation: exploit girişimi (başarı değil)
  - Sınıf: **ANOMALY**. P1+P3 birlikteyse risk High, conf 85 ("girişim olduğuna" dair güven); tek pattern ise Medium, conf 60
  - Implication: verdict'i **hareket ettirmez**. Bu, failed-attempt sayılarında anlaştığımız kuralın aynısı. İnternete açık her IIS bu taramaları alıyor
  - **Status 500'ü "başarısız" olarak etiketleme.** Status kodu yalnızca bağlam olarak raporlanır
- **Gizlilik:** Ham URI rapora `IncludeSensitive` olmadan girmez (query'de token olabilir). Varsayılan olarak pattern ID'si, uzunluk ve 3 örnek satır numarası yazılır.
- **FP riski:** Yetkili vuln scanner/pentest (gerçek girişimdir ama yetkilidir). Uzun path'li legacy uygulamalar P4'ü tetikler, bu yüzden P4 tek başına CONTEXT kalır.

#### S2. Temporary ASP.NET Files / ASPNET_Cache: exploit'in *compile aşamasına ulaştığına* dair iz ⭐

- **Nereden:** `%windir%\Microsoft.NET\Framework{,64}\v4.0.30319\Temporary ASP.NET Files\` (ve v2.0.50727). Ek olarak her uygulamanın `web.config` dosyasındaki `<compilation tempDirectory=…>` değeri ve Unit42'nin işaret ettiği `ASPNET_Cache`.
- **Ne aranır:**
  - `*.compiled` (XML build kaydı): `virtualPath` attribute'unda U+201C/U+201D/U+FF02 **ve** U+2028/U+2029 birlikte (Wiz: "curly quote → `,1)` → line separator"). Ya da virtualPath'in `WinSxS` altını göstermesi.
  - Generated kaynak/`App_Web_*` içinde beklenmedik `#ExternalSource` satırı veya `Shared Sub New` gövdesi (bounded read)
  - `preStartInitList.web` içinde beklenmedik assembly (Unit42: app pool başlarken yüklenen persistence)
  - Bu ağaçta PE ama ASP.NET'e ait olmayan dosya adı (ör. `iisexpress_worker.exe`)
- **Finding (virtualPath Unicode kaçışı):**
  - Fact: "`<path>.compiled` dosyasının virtualPath'i U+2028 ve U+201C içeriyor; mtime T"
  - Interpretation: ASP.NET, saldırgan şekilli bir path için kod üretip derledi. Datadog'a göre kod path check'ten önce çalışabiliyor; dolayısıyla **çalıştırma güçlü olasılık, ama bu dosya tek başına çalıştırmayı kanıtlamaz** (claim wording: "compiled", "executed" değil)
  - Sınıf: **FORENSIC_TRACE**, Risk Critical, conf 90 → bugünkü verdict tablosunda **SUSPICIOUS**
  - FP riski: çok düşük. Meşru bir uygulamada U+2028 içeren virtual path pratikte yok. Yalnızca curly quote'lu dosya adı (ör. `Rapor “Q4”.aspx`) olabilir; bu yüzden **iki karakter sınıfı birlikte** şartı var. Yetkili bir pentest bu izi bırakabilir (yine gerçek exploit'tir)
  - **Karar sana kalıyor (core değişikliği):** FORENSIC_TRACE en fazla SUSPICIOUS'a çıkabiliyor. Bu artefakt "girişim" değil "derleyiciye ulaşmış payload" demek. Seçenekler: (a) şimdilik SUSPICIOUS'ta kalsın (önerim: önce lab'da üret ve FP'yi gör); (b) ileride `verdict.go`'ya "FORENSIC_TRACE Critical ≥90 → LIKELY" kuralı (tüm collector'ları etkiler, ayrı tartışma); (c) S2 + S3 aynı zaman penceresinde ise MALICIOUS_BEHAVIOR korelasyonu (bkz. 3.4)
- `preStartInitList.web` / yabancı PE: **ANOMALY**, High, conf 70 (deploy araçları da yazabilir)

#### S3. w3wp parent → child (geçmiş): 4688, opsiyonel Sysmon 1

- **Nereden:** `eventlog` collector'ının mevcut 4688 sorgusu genişletilir (yeni sorgu açılmaz; aynı event seti, aynı 7 günlük pencere ve limit). Alanlar: `ParentProcessName` (Win10/Server 2016+ 4688 şemasında var **[Doğrula: hedef OS'te]**), `NewProcessName`, `TimeCreated`, `RecordID`.
- **Sınıflandırma:**

| Child (parent = `w3wp.exe`) | Sınıf | Risk / Conf | Gerekçe |
|---|---|---|---|
| `whoami`, `certutil`, `mshta`, `curl`, `bitsadmin`, `net`, `nltest` | FORENSIC_TRACE | Critical / 85 | Web worker'ın recon/download aracı çalıştırması meşru uygulamada çok nadir |
| `cmd`, `powershell`, `pwsh` | FORENSIC_TRACE | High / 75 | Bazı meşru uygulamalar shell çağırır (rapor motorları, eski entegrasyonlar). Exchange sunucuları için ayrıca baseline gerekiyor |
| `MSBuild` | ANOMALY | High / 70 | Unit42 high-fidelity diyor; lab'da benign oranı görülmeden yükseltme |
| `csc`, `vbc`, `cvtres` | **CONTEXT** | Info / 40 | ⚠️ ASP.NET dynamic compilation bunları w3wp'den **meşru olarak** başlatır. Unit42 ve Bitdefender vbc'yi sinyal sayıyor; tek başına FP bombası olur. Yalnızca S2 veya bir shell child'ı ile aynı pencerede anlam kazanır |

  - Fact: "Security 4688 RecordID X: parent w3wp.exe → child whoami.exe, T"
  - Interpretation: web worker bağlamında komut çalıştırma (T1505.003 / T1190 sonrası T1059)
  - Implication: FORENSIC_TRACE High ≥75 → SUSPICIOUS. **App pool kimliği** (SubjectUserName, ör. `IIS APPPOOL\X`) Details'e yazılır; responder hangi site olduğunu buradan bulur
- **Coverage:** 4688 hiç dönmezse veya `ParentProcessName` boşsa partial olur. 4688 audit'i kapalı serverlarda bu sinyal yok; rapor bunu **"w3wp child gözlemlenmedi" değil, "gözlemlenemedi"** diye yazmalı.
- **Prefetch / Amcache ile parent bilgisi alınamaz.** Bu artefaktlar parent içermiyor. Prefetch'te `WHOAMI.EXE-*.pf` dosyasının varlığı yalnızca CONTEXT olabilir (admin de çalıştırır). Koordinatör notundaki "w3wp parent via prefetch/amcache" kısmı bu yüzden düzeltilmeli: bu kaynaklar yalnızca *çalıştırıldı* bilgisini zaman bağlamıyla destekler.

#### S3b. w3wp parent → child (canlı)

- `process` scanner'a parent PID eklenir. PID reuse koruması: parent start time < child start time **ve** parent hâlâ aynı start time ile yaşıyor. Kural evidence-model'deki identity semantiğiyle aynı.
- Canlı `w3wp → cmd/powershell/whoami` → **MALICIOUS_BEHAVIOR** High, conf 80 → SUSPICIOUS. Child bir de dış sokete sahipse ayrı bir korelasyon konusu (bugün aktif kural yok, öyle kalsın).

#### S4. Webroot: yeni veya değişmiş script dosyaları

- **Nereden:** `applicationHost.config` → her site/app/virtualDirectory için `physicalPath` (env değişkenleri expand edilir, her yol `pathguard.Check`'ten geçer; UNC physicalPath **açılmaz**, raporda "remote, skipped" görünür).
- **Ne:** `.aspx .ashx .asmx .asp .cshtml .config .svc .soap` dosyaları, mtime pencere içinde (ve/veya `--iis-since` sonrası).
  - Mevcut `WEBSHELL_ASPX` string imzası bu dosyalara uygulanır
  - **Homoglyph isim:** aynı dizinde `default.aspx` ile `defauIt.aspx` gibi confusable (l/I/1, 0/O) kardeş → ANOMALY High / 80 (Unit42 vakası)
  - Bilinen isimler (`ant.aspx`, `resp1a2b3.aspx`, `nms_k7p.aspx`, `webshell.asp`) **sigpack içerik değişikliğidir** (bkz. 5)
- **Sınıf:** yeni/değişmiş script → **ANOMALY** Medium / 50 (deploy normaldir). İmza eşleşmesi → ANOMALY High / 70. Hash eşleşmesi → CONFIRMED (mevcut filescan yolu)
- **FP:** CI/CD deploy'ları, CMS upload dizinleri. Bu yüzden "son X gün" tek başına verdict'e dokunmaz.

#### S5. `applicationHost.config`: modüller ve handler'lar (IIS persistence, T1505.004)

- `system.webServer/globalModules` → `image` yolu `%windir%\System32\inetsrv\` dışında **ya da** imzasız (mevcut `wintrust` ile) → ANOMALY High / 75
- `modules` / `handlers` içinde beklenmeyen managed type veya `scriptProcessor` → ANOMALY Medium
- `web.config` içinde açık `machineKey` → **EXPOSURE** (key çalınmışsa forged ViewState ile kalıcı RCE riski var; yamadan sonra rotate edilmesi gerekir)
- targetFramework yok veya < 4.6.2 → **POSTURE** (legacy path handling aktif, exploit zinciri için ön koşul)

#### S6. Yama ve reboot durumu → POSTURE

- `%windir%\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll` FileVersion'ı, Release DWORD'üne göre (`HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full\Release`) beklenen fixed build ile karşılaştırılır. **[Doğrula: fixed build numarasının hangi dosyada göründüğünü yamalı hostta kontrol et; yoksa bu kontrol "unknown" döner, tahmin yürütmez]**
- **Patched-on-disk-but-not-reloaded:** dosya yamalı, ama canlı bir `w3wp.exe`'nin start time'ı DLL'in yazılma zamanından eski → POSTURE High: "yama diskte var, eski kod bellekte çalışıyor olabilir; reboot gerekli". Datadog ve Bitdefender'ın "iisreset yetmez, reboot" uyarısının ölçülebilir hali.
- Yamasız + IIS internete açık (`port_scanner` 80/443 listen) → POSTURE Critical. Yine de compromise **değil**.
- 10 Aralık OOB (CVE-2026-105519) için ayrı satır olur: Forms auth + config-based authorization kullanan app varsa kontrol edilir.

#### S7. Post-exploitation boşluklarını kapatan generic iyileştirmeler (IIS collector dışı)

| İyileştirme | Collector | Sınıf |
|---|---|---|
| `svchost.exe` (ve diğer core OS adları) System32/SysWOW64 dışında | filescan / amcache | ANOMALY High / 80 |
| `C:\Windows\Temp`, `C:\Windows\SystemTemp`, `C:\Users\Public` varsayılan köklere | filescan | — (kapsam) |
| Run değeri imzasız exe'yi ProgramData/Public/Temp'ten başlatıyor | persistence | ANOMALY Medium / 65 |
| Task action imzasız + user-writable yol (Windows klasörü altında olsa bile) | schedtask | ANOMALY High / 75 |
| Defender exclusion listesi (Paths/Processes/Extensions); ProgramData/Temp/kök sürücü exclusion'ı | secconfig | POSTURE (tek başına), ANOMALY (user-writable dizin) |
| `xmrig`, `winring0` isim listesi; `.sys` için miner imzası | toolnames / sigpack | ANOMALY |

### 3.4 Verdict'i hareket ettirebilecek sinyaller (özet)

| Sinyal | Sınıf | Tek başına verdict |
|---|---|---|
| S2 `.compiled` Unicode kaçışı | FORENSIC_TRACE Critical/90 | SUSPICIOUS |
| S3 w3wp → recon/download aracı | FORENSIC_TRACE Critical/85 | SUSPICIOUS |
| S3 w3wp → cmd/powershell | FORENSIC_TRACE High/75 | SUSPICIOUS |
| S3b canlı w3wp → shell | MALICIOUS_BEHAVIOR High/80 | SUSPICIOUS |
| Payload hash eşleşmesi (onaylı sigpack) | CONFIRMED Critical/98 | COMPROMISED |
| S1, S4, S5, S7 | ANOMALY | — |
| S6, targetFramework, machineKey | POSTURE / EXPOSURE | — |

**İleride korelasyon adayı (şimdi değil):** S2 (compile T1) + S3 (w3wp child T2, aynı app pool, |T2−T1| < N dk) → MALICIOUS_BEHAVIOR Critical/90 → LIKELY. Ortak entity (app pool / site), karşılaştırılabilir zaman ve iki **bağımsız** kaynak (dosya sistemi vs Security log) şartlarını sağlıyor. Yani evidence-model'deki korelasyon kapısından geçebilecek ilk kural olabilir. Önce S2 ve S3 tek başlarına lab'da doğrulanmalı.

### 3.5 Endpoint güvenliği (collector-endpoint-safety ile uyum)

- Tüm okumalar read-only ve bounded. Log için stream + toplam byte bütçesi; `.compiled` ve kaynak dosyası için max 1 MiB.
- `applicationHost.config`'ten gelen her yol attacker-controllable kabul edilir → `pathguard.Check`. UNC/device path açılmaz.
- `appcmd.exe` **çağrılmaz**: XML doğrudan parse edilir (Wiz'e göre saldırganlar da appcmd kullanıyor; bizim çağrımız log'da onlarınkine karışmasın).
- Ağ çağrısı yok, servis durdurma yok, log'a yazma yok.

---

## 4. Küçük, doğrulanabilir adımlar (Claude Code prompt'ları)

Her biri tek PR/commit boyutunda; testleri var; core'a dokunmuyor.

**Adım 1: Ölü webshell imzasını canlandır (bug fix, en küçük adım)**
```
Load the detection-change and collector-endpoint-safety skills. In internal/collectors/filescan/scanner.go,
targetExtensions lacks .aspx/.ashx/.asp/.php, so sigpack signatures WEBSHELL_ASPX and WEBSHELL_PHP can never
match. Add those four extensions only. Do not add new scan roots and do not change evidence classes
(string matches stay ANOMALY/55). Add a table test proving a .aspx file in a scanned temp dir now reaches
the signature engine and a .txt does not. Run gofmt, go vet (windows/linux/darwin) and go test ./internal/collectors/filescan/...
Report executed vs cross-compiled. No commit.
```

**Adım 2: 4688'de w3wp parent sinyali (mevcut sorgu, yeni sorgu yok)**
```
Load detection-change. In internal/collectors/eventlog/process_creation_windows.go, extend
processCreationFindings to also read ParentProcessName from the same 4688 events (no new wevtutil query,
same limit). When the parent basename is w3wp.exe, classify the child per this table:
whoami/certutil/mshta/curl/bitsadmin/net/nltest -> FORENSIC_TRACE Critical conf 85;
cmd/powershell/pwsh -> FORENSIC_TRACE High conf 75; msbuild -> ANOMALY High 70;
csc/vbc/cvtres -> CONTEXT Info 40 (ASP.NET dynamic compilation is benign).
Emit one finding per child basename with count, first/last time, sample RecordIDs, and SubjectUserName
(app pool identity). Set RawObservationID when count==1 so Validate() passes the source-locator rule.
Wording: "process created", never "executed successfully". If ParentProcessName is empty on all events,
return a PartialCoverageError. Tests: fixture events for each row plus the empty-parent case. Run vet/test as AGENTS.md says.
```

**Adım 3: schedtask sessiz kalma boşluğu**
```
Load detection-change. In internal/collectors/schedtask/scanner_windows.go analyse(), a task whose action is an
unsigned, non-LOLBin binary with no suspiciousArgs match produces no finding, including tasks under
\Microsoft\Windows\. Add one case: action path resolves (pathguard first) to a user-writable location
(C:\ProgramData, C:\Users\Public, %TEMP%, C:\Windows\Temp) and trustedBinary()==false ->
ANOMALY High conf 75, regardless of t.windows. Keep existing cases and their order before this one.
Tests: unsigned ProgramData exe under \Microsoft\Windows\DeviceHealth\ -> finding; signed vendor exe -> none;
System32 binary -> none. Run vet/test.
```

S2 (Temporary ASP.NET Files) ve tam `iis_scanner`, bu üç adım ve bir lab doğrulaması (Windows Server + IIS + yamasız .NET snapshot'ı, ya da elde gerçek bir log/`.compiled` örneği) sonrasına kalmalı. Encoding varsayımlarını görmeden parser yazmak, FN üreten bir kural yazmak demek.

---

## 5. Onayına bağlı sigpack içeriği (kod değil, content governance)

Aşağıdakiler `ioc-content-governance` kapsamında, `docs/operations/content-approvals.md`'ye kayıt düşülerek eklenmeli. **Şu an hiçbiri eklenmedi.**

- `bad_hashes.txt`: TdAgent `nw2.exe` SHA-256 `241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f` (Arctic Wolf). Diğer hash'ler için Bitdefender `malware-ioc` GitHub reposu ve Unit42 IOC listesi; her girişe kaynak URL'si yazılmalı.
- `bad_ips.txt` / `bad_domains.txt`: Datadog, Wiz, Arctic Wolf, Unit42 listeleri. Hatırlatma: DNS/IP IOC'leri bizde ANOMALY/60 (reputation match).
- Webshell / dosya adları (`ant.aspx`, `nms_k7p.aspx`, `resp1a2b3.aspx`, `webshell.asp`, `windows-check-tools.exe`, `GoogleUpdeter`, `WinNetCacheSvc`, `nmsadm`, `svc_iis` prefix'i): isim eşleşmesi ANOMALY kalır. Saldırgan isim değiştirince işe yaramaz; kısa ömürlü içerik.
- `toolnames.go`: `xmrig`, `winring0`. Bu bir kod değişikliği ama içerik niteliğinde.
