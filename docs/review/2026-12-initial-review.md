# Corvus — İlk Kapsamlı Review (Aralık 2026)

**Kapsam:** `report-glass-reskin` dalı, **commit'lenmemiş çalışma ağacı** dahil (HEAD `a8b5a1d`). İnceleme anında
89 değişmiş dosya vardı (+6161/−1272) ve çok sayıda untracked yeni dosya (checkpoint, resource guard,
pilotzip/pilotmetrics, profiles, powershellsyntax…) bulunuyordu. Bu dosyalar commit'lendikçe bulgular değişebilir.
**Yöntem:** salt okunur kod okuma, grep, `go list -deps`, `go vet`, `go test`. Corvus çalıştırılmadı, lab
taraması yapılmadı. **Etiketler:** **[G]** = kodda/veride gözlendi · **[Ç]** = çıkarım · **[D]** = doğrulanmalı.
**Efor ölçeği (tahmin):** XS < 1 saat · S ≈ yarım gün · M = 1–3 gün · L > 3 gün.

## 1. Özet

Corvus'un semantik temeli sağlam. `EvidenceClass`, `RiskLevel`, confidence ve verdict koddan ayrı tutulmuş.
Eşikler `evidence-model.md` ile birebir uyuşuyor. Eksik görünürlük `LIMITED_VISIBILITY` olarak açıkça
gösteriliyor. Scanner binary'si gerçekten offline: `cmd/corvus`, Windows, Linux ve macOS'ta `net/http` veya
`iocupdate` linklemiyor.

Ürünün iddialarıyla çelişen en önemli riskler beş tane. Hepsi küçük ve doğrulanabilir değişikliklerle kapatılabilir.

1. **Müşteri IR verisi repo klasöründe ve gitignore dışında.** `git add -A` bunu commit'leyebilir.
2. **Repo'daki domain IOC listesinde meşru domainler var:** `github.com`, `docs.google.com`, `drive.google.com`,
   `onedrive.live.com`, `pastebin.com`. DNS cache'te eşleşme `FORENSIC_TRACE/HIGH/75` olarak üretiliyor. Bu değer
   `SUSPICIOUS_ACTIVITY` eşiğine tam denk geliyor. Sonuç: neredeyse her uç noktada yanlış "şüpheli" verdict çıkabilir.
3. **Uç noktadan okunan yollar UNC filtresi olmadan açılıyor.** Zamanlanmış görev komutu, servis ImagePath'i ve
   ProfileImagePath değerleri `os.Stat` ile ve WinVerifyTrust ile açılıyor. Bir `\\attacker\share\x.exe` değeri,
   elevated responder oturumunun SMB üzerinden kimlik doğrulaması yapmasına yol açabilir (NTLM sızıntısı / relay).
   Bu hem "ağ çağrısı yok" iddiasını hem de responder'ın güvenliğini ihlal ediyor.
4. **Elevated çalışan alt süreçler PATH üzerinden bulunuyor.** `powershell`, `wevtutil`, `ipconfig` ve `netsh` mutlak
   yolla çağrılmıyor. Ele geçirilmiş bir hostta PATH'e konmuş sahte bir binary admin yetkisiyle çalışabilir.
5. **Coverage dürüstlüğü açıkları var.** `secconfig` komut hatalarını yutuyor ve hata durumunda bile "No Volume
   Shadow Copies found" bulgusu üretiyor. File-scan worker'ında `recover` yok; tek bir bozuk dosya tüm taramayı
   düşürebilir.

Test durumu iyi:
- `go vet ./...` Windows, Linux ve macOS'ta temiz.
- `go test ./...`: 33 paket geçti, 2 pakette test yok.

Coverage dağılımı dengesiz: cred %5.5, amcache %11, persistence %24, `cmd/sigpack` %0.

## 2. Güçlü yönler

- **Semantik model koda işlenmiş [G].**
  - `internal/core/evidence.go`: yalnızca CONFIRMED, MALICIOUS ve FORENSIC sınıfları verdict'i etkileyebiliyor
    (`AffectsThreatAssessment`, `:58-65`).
  - `verdict.go:51-84` eşikleri dokümanla birebir aynı.
  - Correlation'a ek yetki verilmiyor.
- **Offline iddiası doğrulandı [G].**
  - `go list -deps ./cmd/corvus` üç işletim sisteminde de `net/http`, `iocupdate` veya `vuln` içermiyor.
  - WinVerifyTrust `WTD_REVOKE_NONE` ve `WTD_CACHE_ONLY_URL_RETRIEVAL` ile çağrılıyor
    (`internal/wintrust/wintrust_windows.go:57-59,114,118`).
  - DNS lookup, dial ve listen çağrısı yok.
- **Registry erişimi salt okunur [G].** Tüm `OpenKey` çağrıları `QUERY_VALUE` / `ENUMERATE_SUB_KEYS` kullanıyor.
  Create, Set, Delete, `RegLoadKey` yok. Offline hive'lar `regparser` ile parse ediliyor.
- **Görünürlük dürüstlüğü [G].**
  - Collector durumları success / partial / failed / unsupported / skipped olarak ayrılıyor.
  - PARTIAL 0.5 sayılıyor.
  - Checkpoint, rapor tamamlanmamışsa `unfinished` olarak işaretliyor.
  - Rapor dosyaları atomik yazılıyor (temp + Sync + Rename, `report/report.go:72-98`).
  - Collector panic'leri yakalanıyor (`core/registry.go:204-210`).
- **İçerik güven sınırı [G].**
  - Sigpack Ed25519 imzalı, closed-manifest kullanıyor ve path containment kontrolü yapıyor (`internal/sigpack`).
  - YARA sidecar'ın SHA-256'sı çalıştırmadan önce ve sonra kontrol ediliyor.
  - Community YARA varsayılan olarak kapalı (`--enable-community-yara`, `cmd/corvus/main.go:91`).
- **Gizlilik [G].**
  - Hassas kanıt opt-in (`IncludeSensitive`).
  - Credential collector sadece varlık kontrolü yapıyor.
  - `netsh wlan show profiles` `key=clear` olmadan çağrılıyor.
- **Process kimliği tasarımı [G].** Bağlantı PID + start time ile kuruluyor; PID reuse ayırt ediliyor.
  `raw_observation_id` aynı gözlemden türetilen bağımlı bulguları işaretliyor. Correlation kontratının
  "collector sayısı kanıt değildir" ilkesi koda yansımış.
- **Test ve CI [G].**
  - Paket coverage'ı: network %89, report %88, wintrust %91, prefetch %88, service %86, powershellsyntax %100.
  - process, browser, schedtask, filescan policy ve DNS için benign test var.
  - CI 3 işletim sisteminde test + vet, Windows'ta race ve 5 hedefte `-trimpath` cross-build çalıştırıyor.
- **Paketleme disiplini [G].** `scripts/package-windows-pilot.ps1` şunları zorunlu tutuyor: temiz ve isimli commit,
  `-mod=readonly`, `SOURCE_DATE_EPOCH`, sidecar provenance ve ACL / reparse-point kontrolleri. `cmd/pilotzip`
  deterministik ZIP üretiyor.

## 3. Zayıf yönler / riskler

### 3.1 Read-only ve offline garantisi
- **UNC yolları açılıyor [G] + lab doğrulaması gerekli [D].**
  - `schedtask/scanner_windows.go:286-295`: `trustedBinary` görev komutunu filtresiz şekilde `os.Stat` ve
    `CheckFileSignature`'a veriyor.
  - `service/scanner_windows.go:178-182`: `userWritable` substring eşleşmesi yapıyor; `\\host\users\x.exe` gibi bir
    yol bu kontrolden geçiyor.
  - `internal/profiles/profiles_windows.go:45-75`: ProfileImagePath kontrol edilmeden açılıyor.
  - Merkezi bir UNC / device-path guard yok.
  - [Ç] Uç nokta izole değilse responder kimlik bilgileri SMB veya WebDAV ile dışarı gidebilir.
- **PATH üzerinden çalışan alt süreçler [G].**
  - `secconfig/scanner_windows.go:36` ve `service/scanner_windows.go:79` → `powershell`
  - `eventlog/query_windows.go:59,169,181` → `wevtutil`
  - `dns/scanner_windows.go:186` → `ipconfig`
  - `cred/scanner_windows.go:238` → `netsh`
  - Doğru örnek zaten var: `schedtask` mutlak `System32\schtasks.exe` yolu kullanıyor (`:234`).
- **Corvus kendi izini bırakıyor ve bu dokümante edilmemiş [G/Ç].**
  - Alt süreçler Prefetch, Amcache ve Security 4688 kayıtları oluşturur. PowerShell 4104 kaydı da üretebilir.
  - Collector sırasında prefetch ve amcache, bu alt süreçlerden sonra çalışıyor (`main.go:56-61`).
  - Eventlog, process, prefetch ve amcache collector'larında Corvus'un kendi süreçlerini filtreleyen bir mantık
    bulunamadı. Bunun gerçekten bulgu üretip üretmediği [D].
  - gopsutil `init()` sırasında kendi token'ında SeDebugPrivilege'ı açıyor. Audit açıksa bu 4703 olayı üretebilir.
  - README'deki "Corvus never modifies system state" ifadesi bu ayrıntıları kapsamayacak kadar mutlak.
- **Diğer küçük noktalar.**
  - Linux'ta `O_NOATIME` kullanılmıyor; okunan dosyaların atime değeri güncellenir [G].
  - Linux/macOS'ta varsayılan çıktı klasörü `.`; bu klasör tarama kapsamından hariç tutulmuyor [G].
  - Kullanılmayan `internal/iocupdate/yara.go:102` içinde `RemoveAll` var. Bugün erişilemiyor, ileride bir CLI'a
    bağlanırsa dikkat edilmeli [G].

### 3.2 Kanıt kalitesi ve izlenebilirlik
- **Kaynak bulucu (locator) zorunlu değil [G].**
  - `Finding.Validate()` (`core/finding.go:145-184`) sadece biçimi kontrol ediyor; path, key veya record id istemiyor.
  - Geçersiz bulgular `cmd/corvus/main.go:336-341`'de sadece uyarıyla atılıyor; collector durumu değişmiyor.
- **Collector bazında eksikler [G]:**

| Collector | Eksik |
|---|---|
| pshistory | dosya yolu ve satır numarası yok (en zayıf) |
| filescan | YARA ve string-signature bulgularında sha256 yok (hesaplanmasına rağmen); dosya mtime/size yok; hangi IOC listesiyle eşleştiği yok |
| eventlog | 4625, 4720 ve 7045 bulgularında RecordID yok |
| amcache / BAM | hive, key, SID ve FILETIME bilgisi yok |
| certstore | thumbprint yok |
| dns | ObservedAt yok |
| ports | ObservedAt ve start time yok (network'te var) |
| memscan | canonical PID ve start time alanları kullanılmıyor |
| secconfig | registry key ve value yazılmıyor |
| İyi örnek | network ve process (path, PID+start, ObservedAt, raw id) |

- **Fazla iddialı ifadeler (claim discipline) [G]:**
  - `filescan/scanner.go:724-725` "Malicious file detected… matches known malware signature": aslında yalnızca
    hash listesi eşleşmesi var ve kaynağı kaydedilmiyor.
  - `browser/scanner.go:226-228` "Known malicious extension": koda gömülü 2 extension ID; CRITICAL/95 ile
    `COMPROMISED` üretebiliyor; provenance yok [D].
  - `eventlog/authparse.go:216` "Brute-force pattern": Linux'ta FORENSIC/HIGH/85, yani verdict'i etkiliyor.
  - `memscan/scanner_linux.go:124` "possible injected code".
  - `dns/scanner_windows.go:175` "data encoded into DNS queries".
  - `certstore/pemaudit.go:120` "attacker-installed".
- **Çalışmayan correlation kuralları [G].** `core/correlator.go:35,46`, `eventlog.log_cleared` bulgusunun
  `MALICIOUS_BEHAVIOR` olmasını istiyor. Ama üretici bu bulguyu `ANOMALY` olarak işaretliyor
  (`eventlog/scanner_windows.go:52-60`). Sonuç: kurallar üretimde hiç tetiklenmiyor ve sadece testler onları
  "çalışıyor" gösteriyor. Ayrıca `correlationProcessLinkage` ve `correlationInputsMayBeDependent` dead code.
- **Varsayılan sınıf tuzağı [G/Ç].** `DefaultEvidenceClass` (`core/evidence.go:91-96`) 11 modül için
  `MALICIOUS_BEHAVIOR` döndürüyor. Bugün sadece iki üretici bu varsayılana düşüyor: `memscan/scanner_linux.go:129`
  (55) ve `service/scanner_darwin.go:117` (65). İkisi de eşiğin altında. Ancak yeni bir bulgu sınıf belirtmeyi
  unutursa sessizce `SUSPICIOUS` üretebilir. Fonksiyonun yorumu "fail safe" diyor, ama bu modüller için davranış
  fail-open.
- **Gizlilik tutarsızlığı [G].** Linux systemd `exec` (`service/scanner_linux.go:70`) ve macOS launchd
  `program_args` (`service/scanner_darwin.go:89,105`) redakte edilmiyor. Windows'taki eşdeğerleri ediliyor.

### 3.3 FP/TP
**Tespit mantığının yerleri:**
- Kodun içine gömülü listeler ve regex'ler:
  - process LOLBin tablosu: `process/scanner.go:57-101`
  - schedtask: `:42-68`
  - service: `:30-52`
  - DNS entropi eşikleri: `dns/scanner_windows.go:99-134`
  - PE entropisi > 7.0: `filescan/pe.go:16-20`
  - memscan JIT allowlist: `:52-66`
  - browser izin tablosu: `:29-41`
  - eventlog eşikleri: `scanner_windows.go:217-256`, `authparse.go:161-208`
- Sigpack içerikleri: IOC txt dosyaları, `malware_signatures.json` (25 kayıt), YARA kuralları.
- FP azaltma mekanizmaları (WinTrust imza güveni, installer matrisi, trusted downgrade) ağırlıklı olarak filescan'de.
  Process, persistence, attackvec, DNS ve browser imza güvenini kullanmıyor.

**Başlıca FP kaynakları:**
1. **IOC verisi kirli [G].** `bad_domains.txt` 829.756 satır ve meşru domainler içeriyor (bkz. Özet). Liste
   2026-08-24 tarihli. Updater'da benign/top-domain hariç tutma listesi yok. Kök neden [D]: hangi feed bu domainleri
   ekliyor? Dosya başlığında URLhaus/OpenPhish yazıyor, ama `iocupdate/feeds.go` listesi farklı; başlık ile kod
   arasında drift var. Pilotta kullanılan imzalı pack'te aynı içeriğin olup olmadığı da [D].
2. **Bad-IP eşleşmesi CRITICAL/95 [G]** (`network/scanner.go:280-298`). Kayıtların ömrü (expiry) yok ve liste yaşı
   çalışma anında kontrol edilmiyor. [Ç] IP'ler el değiştirir, CDN/cloud adresleri sürekli döner; confidence bu yüzden
   fazla yüksek.
3. **Yola dayalı güven ve "user-writable" tanımı geniş [G].**
   - `collectorutil/paths.go:11-27`: `/appdata/` ve `/home/` geçen her yol şüpheli sayılıyor.
   - `service/scanner_windows.go:46`: `\users\` geçen her yol "user-writable" sayılıyor.
   - memscan'de sadece `C:\Windows` ve `Program Files` önekleri güvenilir.
   - [Ç] `AppData\Local\Programs` altına kurulan Teams, VS Code, Chrome gibi uygulamalar FP üretir.
4. **Bazı kurallar çok kaba [G].**
   - Her `.xll` dosyası HIGH/75 (attackvec).
   - mshta, regsvr32, certutil, bitsadmin, msiexec veya rundll32'nin herhangi bir harici bağlantısı HIGH/85.
     Eşleşme sadece süreç adına göre yapılıyor.
   - Process kuralları exe yoluna değil süreç adına bakıyor.
5. **Eventlog eşikleri bağlamsız [G].** Windows'ta 7 günde 10 adet 4625 olayı Medium; kaynak IP ve logon type'a
   göre ayrım yapılmıyor. Unix'te tek bir başarısız giriş + başarılı giriş Medium.
6. **DGA heuristiği sabit eşikli [G].** Tek benign testi `google.com`. [Ç] Uzun tenant ve CDN adları tetikleyebilir.
7. **secconfig'de hata = bulgu [G]** (bkz. 3.4).

**Başlıca kaçırma (FN) riskleri:**
1. **Hash IOC'nin yaklaşık yarısı ölü [G].** 1.509 SHA-1 kaydı hiç eşleşmez, çünkü sadece sha256 karşılaştırılıyor
   (`filescan/scanner.go:722`). 17 satır `hash # yorum` biçiminde ve satırın tamamı anahtar olarak saklanıyor
   (`collectorutil/proc.go:123-140`). Dosya okunamazsa sessizce boş küme dönüyor.
2. **İmza güveni kötüye kullanılabilir [G/Ç].**
   - Trusted imzalı bir dosyadaki generic YARA eşleşmesi INFO/25'e düşürülüyor (`filescan/policy.go:79-94`).
   - Hiçbir kural `corvus_high_specificity` tag'i taşımıyor.
   - [Ç] Community YARA açıksa BYOVD (imzalı zafiyetli driver) kuralları etkisiz kalır.
   - `revoked_certs.txt` boş ve online revocation kapalı (bilinçli bir tercih). Bu yüzden çalınmış sertifikayla
     imzalanmış dosyalar trusted sayılır.
3. **schedtask kolay atlatılır [G].**
   - İmzalı ve LOLBin listesinde olmayan bir komut argümanlarına bakılmadan atlanıyor (msbuild, installutil,
     forfiles, curl).
   - `authorSafe()` saldırganın da yazabildiği Author alanına güveniyor.
   - `\Microsoft\Windows\` altındaki görevler hidden/elevated kontrollerinden muaf.
4. **memscan kör noktaları [G].** powershell, pwsh ve dotnet JIT allowlist'inde. svchost ve lsass tamamen atlanıyor.
5. **filescan kör noktaları [G].**
   - Seçim uzantıya göre yapılıyor; bu yüzden webshell (.php/.aspx) ve ransom-note imzaları hiç çalışmıyor.
   - `installer`, `node_modules`, `assembly` gibi isimli klasörler diskin her yerinde atlanıyor (`:52-57`).
   - `%LOCALAPPDATA%` (Temp hariç) varsayılan kapsamın dışında.
6. **Windows persistence kapsamı dar [G/D].** Sadece Run, RunOnce ve Startup klasörü taranıyor
   (`persistence/windows.go:25-28`). WMI, IFEO, Winlogon ve COM hijack konumlarının başka bir yerde kapsanıp
   kapsanmadığı [D].

### 3.4 Kod kalitesi
- **Hata yönetimi [G].**
  - Sadece 8 collector `NewPartialCoverageError` kullanıyor.
  - `secconfig`:
    - `_ = cmd.Run()` (`:39`) komut hatasını atıyor.
    - `vssCheck` (`:242-248`) boş çıktıyı "shadow copy yok" olarak yorumluyor.
    - `Scan` her zaman `nil` dönüyor.
    - "no items found" gibi İngilizce string eşleşmeleri var; Türkçe Windows'ta çalışmayabilir [D].
  - Eski persistence yolu `access denied` hatasını sessizce atlıyor (`persistence/windows.go:37-58`).
  - `internal/` içinde 46 doğrudan `fmt.Print*` çağrısı var; konsol katmanı atlanıyor.
- **Dayanıklılık [G].**
  - File-scan worker goroutine'inde `recover` yok (`filescan/scanner.go:410`; paket içinde `recover()` yok).
    Saldırganın kontrol ettiği PE/LNK girdisi parse edilirken oluşan bir panic tüm süreci düşürür. Checkpoint bu
    durumda `unfinished` olarak kalır.
  - Collector başına timeout yok ve collector'lar sırayla çalışıyor. Context'i dinlemeyen bir alt süreç ya da WMI
    çağrısı taramayı 2 saatlik global timeout'a kadar bloke edebilir [Ç].
- **Tekrar eden kod [G].**
  - LOLBin / şüpheli komut listeleri 4–5 ayrı yerde: process, schedtask, service×2, `collectorutil/toolnames.go`.
    Gerekçe: bu sadece estetik bir sorun değil. Listeler birbirinden kayarsa collector'lar arasında FP/TP tutarsızlığı
    oluşur. Tek kaynağa taşınması önerilir.
  - `truncate()` 9 kez tekrar ediyor. Bu kozmetik bir durum ve ayrı bir refactor önerilmiyor.
  - Profil gezme mantığı 4 collector'da tekrar ediyor. Yeni `internal/profiles` paketi var ama tutarlı kullanılmıyor
    [D].
- **Test coverage (yerelde Windows'ta ölçüldü; platforma özel dosyalar sayıya dahil) [G]:**
  - En düşük paketler:
    - cred %5.5
    - profiles %10.6
    - amcache %11.2
    - secconfig %18.8
    - memscan %23.1
    - persistence %23.6 (çekirdek tehdit collector'ı)
    - ports %26
    - certstore %28
    - hosts %29
  - `cmd/sigpack` (güven sınırı CLI'ı) ve `cmd/baseline` %0.
  - IOC verisinin kendisini test eden bir test yok: benign domain kontrolü veya hash formatı kontrolü bulunmuyor.
- **Araç uyumsuzluğu [G].** `internal/baseline` sadece schema `"3.1"` kabul ediyor (`baseline.go:291,313`). Scanner
  ise `3.4` yazıyor (`report.go:51`). Bunun bilinçli bir sabitleme mi yoksa kopukluk mu olduğu [D]; protokol
  dokümanı "schema 3.1" diyor.

### 3.5 Build / release / repo hijyeni
- **Doğrulanan komut sonuçları [G]:**

| Komut | Sonuç |
|---|---|
| `go vet ./...` (windows/amd64, yerel go1.26.7, CGO=1) | temiz |
| `GOOS=linux CGO_ENABLED=0 go vet ./...` | temiz |
| `GOOS=darwin CGO_ENABLED=0 go vet ./...` | temiz |
| `go test -count=1 ./...` | 33 ok, 2 "no test files" (cmd/baseline, cmd/sigpack) |
| `go test -tags yara ./internal/collectors/filescan/` (Windows) | ok |
| `GOOS=linux go vet -tags yara ./internal/collectors/filescan/` | **derleme hatası:** `undefined: yaraEngine` |

  Not: `-race` yerelde çalıştırılmadı; CI'da var. Yerel Go sürümü 1.26.7, go.mod ise 1.25.0.
- **CI açığı [G].** CI `-tags yara` kullanmıyor. Windows pilotunun gerçek YARA yolu sadece paketleme script'inde
  derleniyor. Linux/macOS'ta `yara` tag'i derlenmiyor; bir stub ya da açık bir build constraint gerekli.
- **Bağımlılıklar [G].** gopsutil v4, x/sys, regparser. Hiçbiri çalışma anında ağ kullanmıyor. `vendor/` yok; offline
  build için önceden doldurulmuş bir module cache gerekiyor.
- **Repo hijyeni [G]:**
  - **`Corvus_reports/` gitignore'da değil.** İçinde müşteri adlı bir klasör ve gerçek IR materyali var: `.evtx`,
    `.ps1`, `.lnk`, `IR_*.txt`. 29 untracked dosya. İçerik okunmadı. Bu durum AGENTS.md'deki "customer evidence"
    yasağını doğrudan ihlal ediyor. Klasörde olası zararlı örnekler de olabilir [Ç].
  - Tracked 1.970 dosyanın 1.763'ü community YARA. `bad_domains.txt`, `bad_ips.txt` gibi üretim IOC listeleri de
    tracked. Repository foundation cleanup tasarımı (`docs/architecture/2026-08-29-…:139-144`) bunların repo'dan
    çıkarılmasını hedefliyor, ama bu henüz yapılmamış.
  - Kök dizindeki `yara_rules/`, `sigpack/tp/yara/` ile içerik olarak ayrışmış, daha eski bir kopya ve koddan
    referans verilmiyor.
  - `scripts/build.bat` LF satır sonuna sahip, ama `.gitattributes` CRLF istiyor. `:package` label'ları
    erişilemiyor.
  - Repo kökünde eski `corvus.exe` ve rapor dosyaları duruyor (ignore'lu).
  - Git tarafından dışlanmış `corvus-product-foundation-v3-overlay/` klasörü, `.worktrees/` ve `.local/` içinde eski
    AGENTS.md kopyaları var. Workspace'i tarayan agent'lar bunları görüyor; nitekim bu review sırasında Glob onları
    buldu.
- **Lisans çelişkisi [G].**
  - `LICENSE` dosyası **MIT**. AGENTS.md ve product doctrine ise "Corvus is proprietary/closed source" diyor.
  - Community kurallarının lisansları: Elastic License v2 (1.040 dosya), DRL 1.1 (yaklaşık 205 dosya),
    **CC BY-NC 4.0** (6 dosya, ticari olmayan kullanım şartı), BSD-2, MIT, OGL ve Volexity.
  - LICENSE/NOTICE dosyası yok.
  - Ticari bir üründe bu kuralların bundle'lanıp bundle'lanamayacağı **hukuki doğrulama gerektirir [D]**.
    Bunu bir agent karara bağlayamaz.

## 4. Öncelikli iyileştirmeler

### Kritik
| # | İyileştirme | Neden önemli (etki) | Efor |
|---|---|---|---|
| K1 | `Corvus_reports/` içeriğini repo dışına (ör. şifreli ve özel bir klasöre) taşı; `.gitignore`'a `/Corvus_reports/` ekle | Müşteri verisinin yanlışlıkla commit'lenmesi ve olası zararlı örneklerin repo'ya girmesi engellenir. Gizlilik ve sözleşme riski | XS (taşımayı Burak yapmalı) |
| K2 | IOC veri hijyeni: (a) updater'a benign/top-domain hariç tutma listesi; (b) `bad_domains` için "bilinen meşru domain yok" veri testi; (c) DNS cache eşleşmesinin sınıf/confidence değerini detection-change kapısıyla yeniden kalibre et (cache varlığı bağlantı değildir) | Yaygın SaaS domainleri yüzünden neredeyse her hostta yanlış `SUSPICIOUS_ACTIVITY` çıkabilir. Ürünün "alarm değil anlam" ilkesine doğrudan zarar verir | S–M |
| K3 | Merkezi bir UNC / device-path guard (`\\`, `\\?\UNC\`, `\\host@SSL\`) yaz ve uç noktadan okunan tüm yollara (schedtask, service, profiles, imza kontrolleri) uygula. Reddedilen yol bulguda "network path, not accessed" diye görünsün | Responder kimlik bilgilerinin sızması ve offline iddiasının ihlali önlenir. Pozitif test: UNC reddedilir. Benign test: `C:\…` çalışmaya devam eder. Lab'da paket yakalama ile doğrulanır | S |

### Yüksek
| # | İyileştirme | Etki | Efor |
|---|---|---|---|
| Y1 | `powershell`, `wevtutil`, `ipconfig` ve `netsh`'i mutlak `%SystemRoot%\System32\…` yoluyla çağır (schtasks'taki gibi) | Ele geçirilmiş hostta PATH üzerinden admin yetkisiyle kod çalışması engellenir | XS–S |
| Y2 | secconfig'de komut hatası "partial coverage" olsun, bulgu olmasın; VSS bulgusu sadece başarılı komut çıktısından üretilsin; locale'e bağımlı string eşleşmeleri gözden geçirilsin [D: Türkçe Windows'ta test] | Coverage dürüstlüğü korunur ve sahte "shadow copy yok" bulgusu kalkar | S |
| Y3 | Hash IOC loader: satır içi `#` yorumlarını temizle; SHA-1 kayıtlarını ya destekle ya da açıkça reddedip metriklere yaz; yüklenen kayıt sayısını rapora koy | Listenin yaklaşık yarısı ölü. Hash eşleşmesi ise ürünün tek gerçek `COMPROMISED` yolu | S |
| Y4 | File-scan worker'ına `recover` ekle; panic olursa dosya başına hata olarak kaydet ve collector'ı partial işaretle | Saldırganın kontrol ettiği tek bir dosya tüm taramayı düşüremez | XS–S |
| Y5 | Verdict'i etkileyen bulguların ifadelerini düzelt (hash, browser ID, Linux brute-force) ve report assertion testleri ekle; browser'a gömülü ID'lerin kaynağını belgele ya da sınıfını düşür | Claim discipline sağlanır. Müşteriye giden raporda kanıtın desteklemediği bir "malicious" iddiası olmaz | S |
| Y6 | Commit'lenmemiş büyük batch'i (89 dosya + yeni paketler) bağımsız test edilebilir commit'lere böl; dal adı (`report-glass-reskin`) içerikle uyuşmuyor | Çalışma kaybı riski azalır, review edilebilirlik ve bounded-batch ilkesi sağlanır | M |
| Y7 | Community YARA ve LICENSE (MIT ↔ proprietary) için insan/hukuk kararı al; karara kadar community içeriğini release'den dışla (zaten varsayılan olarak kapalı) | Ticari dağıtımda lisans ihlali riski var | Karar + XS |

### Orta
| # | İyileştirme | Etki | Efor |
|---|---|---|---|
| O1 | İzlenebilirlik adımları: pshistory için path+satır, YARA/string-sig için sha256, IOC kaynak alanı (`ioc_source`/list), eventlog 4625/4720/7045 için RecordID, amcache için key+FILETIME | Her bulgu kaynağına geri izlenebilir. Responder doğrulamayı hızlandırır | M (collector başına S) |
| O2 | `Validate()` verdict'i etkileyen sınıflar için en az bir locator istesin; geçersiz bulgu atılırsa collector partial olsun | İzlenebilirlik eksikleri test aşamasında yakalanır | S |
| O3 | Ölü correlation kuralları: correlation kontratına göre ya yeniden tasarla ya da kaldır; dead code'u temizle | Testlerin verdiği sahte güven ortadan kalkar | S |
| O4 | `DefaultEvidenceClass` içinde tehdit modüllerinin varsayılanını `ANOMALY` yap (gerçek fail-safe) + test | Gelecekteki sessiz FP tuzağı kapanır. Bugünkü davranış değişmez; etkilenen iki üretici eşiğin altında | XS–S |
| O5 | CI'a Windows `-tags yara` vet+test job'u ekle; `!windows && yara` için stub ya da build constraint ekle; gofmt kontrolü ekle | Pilotun gerçek derleme yolu her push'ta doğrulanır | S |
| O6 | Self-footprint'i dokümante et (alt süreçler, Prefetch/4688, SeDebugPrivilege); Corvus'un kendi alt süreçleri ve eski çalıştırmaları bulgu üretiyor mu test et [D] | Kanıt kirliliği şeffaf olur ve README iddiası doğru hale gelir | S |
| O7 | FP odaklı kalibrasyon (her biri benign fixture ile): `IsSuspiciousUserlandPath`, service `\users\`, memscan önek güveni, `.xll`, LOLBin socket kuralları, 4625 eşiği (IP/logon type ayrımı), Unix brute-force sırası | Clean-host FP oranı düşer | M (madde başına S) |
| O8 | LOLBin listelerini tek kaynağa topla (`collectorutil`) | Collector'lar arası tutarsız sınıflandırma engellenir | S–M |
| O9 | Collector başına timeout ve dosya bazlı hata sayaçları ekle | Bir collector'ın asılı kalması tüm taramayı bloke etmez | M |
| O10 | TP kör noktaları: schedtask'taki "imzalı = atla" kuralı ve Author güveni, filescan'deki uzantı/klasör atlamaları (ölü webshell imzaları), persistence kapsamı [D], imzalı dosyada YARA downgrade'i (BYOVD) | Gerçek saldırıları kaçırma riski azalır | M–L |
| O11 | Coverage: önce `cmd/sigpack` (güven sınırı), persistence, secconfig ve cred; IOC veri testleri | Kritik yollar regresyona karşı korunur | M |
| O12 | Dokümanları runtime ile hizala: README Nix kolonu (`profile.go:60-65` ile çelişiyor), AGENTS repo haritası, evidence-model'daki schema referansı, `baseline` ile 3.4 uyumu [D]; `yara_rules/` klasörünü kaldır; build.bat satır sonu ve ölü label'lar | Agent'lar ve insanlar yanlış bilgiyle çalışmaz | S |
| O13 | Linux/macOS'ta hassas kanıt redaksiyonunu Windows ile eşitle | Gizlilik tutarlılığı sağlanır | XS–S |

## 5. AGENTS.md / CLAUDE.md önerileri

**Gözlem:**
- Repo'da `CLAUDE.md` yok.
- Bu oturumda Claude Code `AGENTS.md`'yi proje talimatı olarak yükledi.
- AGENTS.md'nin istediği `detection-change` skill'i `.opencode/skills/` altında. Claude Code skill'leri
  `.claude/skills/` altında arıyor ve `/.claude/` gitignore'da. Nitekim bu oturumun skill listesinde
  `detection-change` görünmedi [G]. Sonuç: Claude Code bu kuralı otomatik olarak tetikleyemiyor.

**Her turda gerekli (AGENTS.md'de kalsın, kısalsın):**
- North Star (2–3 satır)
- Sınırlar: read-only, offline, proprietary + müşteri verisi repo dışında, missing coverage ≠ negatif sonuç
- Semantik kontratın 4 satırlık özeti ve "yeni taksonomi yok" kuralı
- Git güvenliği
- Güncel repo haritası
- **Eksik olan:** build ve test komutları (`go test ./... -count=1`, `go vet ./...`, cross-OS vet, `-tags yara`)
- Skill tablosu: ad + tetikleyici
- **Yeni endpoint-safety kuralı:** mutlak exe yolu, UNC'ye dokunma, alt süreç sadece read-only

**Skill'e taşınmalı (her turda token harcamasın):**
- Claim Discipline kelime listesi ve kavramsal ayrımlar
- Correlation Contract maddeleri
- Remediation/Reports ayrıntıları
- 7 adımlı Detection Work Protocol

Bunlar `detection-change/SKILL.md`'de neredeyse birebir tekrarlanıyor. Yaklaşık 70 satır çift tutuluyor, bu da her turda
token maliyeti ve iki yerde farklılaşma riski demek.

**Eksik / çelişen:**
- `LICENSE` MIT ↔ "proprietary": karar verilmeli.
- Eski overlay'deki (v3) 3. parti içerik provenance/lisans ve "AI release onayı veremez" ilkeleri mevcut AGENTS.md'de
  yok. Repo'da community YARA bulunduğu için bu ilkeler geri eklenmeli.
- README'deki "never modifies system state" ifadesi self-footprint açısından gevşetilmeli.
- `evidence-model.md` örneğindeki "LOLBin outbound activity" ifadesi claim discipline'deki "outbound" kısıtıyla
  gerilim yaratıyor; ifade "LOLBin process with an external socket observed" gibi olmalı.
- Repo içindeki eski AGENTS kopyaları (overlay, `.worktrees`, `.local`) agent'ları yanıltabilir. Bunları repo
  klasörü dışına arşivlemek önerilir.

**CLAUDE.md önerisi:** vendor-agnostic ilkeyi korumak için içerik AGENTS.md'de kalsın. `CLAUDE.md` sadece ince bir
adaptör olsun: `@AGENTS.md` importu ve skill konumu notu. Skill'lerin kanonik yeri tek olmalı. Seçenekler:
- `.gitignore`'a `!/.claude/skills/` istisnası ekleyip skill'leri oraya koymak
- kanonik `skills/` klasörü + araç başına senkron

Claude Code'un alternatif skill dizini desteği resmi dokümandan doğrulanmalı [D].

## 6. Skill önerileri

| Skill | Ne zaman tetiklenir | Neden skill (CLAUDE.md/AGENTS.md değil) |
|---|---|---|
| `detection-change` (mevcut; Claude Code için görünür yapılmalı) | Finding, detector, correlation veya rapor ifadesi değiştiğinde | Uzun bir kapı listesi ve sadece tespit işinde gerekli. Şu an AGENTS.md ile çift tutuluyor |
| `collector-endpoint-safety` | Yeni bir collector eklenirken, ya da exec, dosya/registry açma veya hata yolu değişirken | Read-only API, mutlak exe yolu, UNC guard, partial coverage, timeout, locale bağımsızlığı, redaksiyon ve self-footprint kontrol listesi. Bu review'daki K3, Y1, Y2 ve Y4 bulgularını önlerdi |
| `ioc-content-governance` | `sigpack/tp`, `iocupdate` veya community YARA'ya dokunulduğunda | Provenance, lisans, benign-domain testi, hash formatı, liste yaşı ve "insan onayı" adımları. Seyrek ama yüksek riskli bir iş. K2, Y3 ve Y7'yi önlerdi |
| `cross-platform-verification` | `_windows`/`_linux`/`_darwin` dosyaları veya build tag'leri değiştiğinde | Cross-OS vet, `-tags yara`, "derlendi ≠ doğrulandı" raporlaması. yara tag açığını yakalardı. Overlay'de taslağı var |
| `pilot-release-packaging` | Build, paketleme, imzalama veya sigpack verify işlerinde | Env var'lar, temiz commit, sidecar provenance, ACL ve hash kaydı. `build.md`'deki prosedürün uygulanabilir kontrol listesi. Overlay'deki `sigpack-trust-boundary` taslağı birleştirilebilir |
| `fp-calibration-baseline` | Eşik, confidence veya sınıf kalibrasyonunda; clean-host veri toplarken | `clean-host-baseline.md` prosedürü, `cmd/baseline`/`pilotmetrics` kullanımı ve raporların repo dışında tutulması. Uzun ve sadece kalibrasyon sırasında gerekli |
| `commit-scope-check` | Commit veya merge öncesinde | Bounded batch, artefakt/müşteri verisi kontrolü, line-ending churn, test+vet+cross-vet. Burak'ın genel tercihlerinde var, repo'ya özel bir kontrol listesi olarak tekrar kullanılabilir |

Not: overlay'deki `root-cause-debugging`, `report-ux` ve `response-safety` taslakları da iyi adaylar. Ancak önce bu
7'si için tek bir skill dizini kararı verilmeli.

## 7. Önerilen yol haritası (küçük, doğrulanabilir adımlar)

| Adım | İş | Bitti kriteri / doğrulama |
|---|---|---|
| 0 | Mevcut çalışmayı bounded commit'lerle koru (Y6). Müşteri verisini taşı ve `.gitignore`'a ekle (K1) | `git status` temiz ya da sadece bilinçli dosyalar kalmış; `git check-ignore Corvus_reports` eşleşiyor |
| 1 | UNC guard (K3) | Pozitif + benign unit test geçiyor; lab'da UNC'li görev ile paket yakalamada SMB trafiği yok |
| 2 | Mutlak System32 yolları (Y1) | Test: komut yolu `SystemRoot`'tan türetiliyor; `go test ./internal/collectors/...` geçiyor |
| 3 | IOC veri testi + updater exclusion + hash loader düzeltmesi (K2a-b, Y3) | Veri testi mevcut `bad_domains` ile **başarısız** oluyor (beklenen), temizlikten sonra geçiyor; loader yorum/SHA-1 testleri geçiyor |
| 4 | DNS cache eşleşmesini detection-change kapısıyla yeniden sınıflandır (K2c) | Pozitif + benign test; clean-host raporunda `SUSPICIOUS` sayısı ölçülüyor |
| 5 | secconfig coverage dürüstlüğü (Y2) | Komut hatası partial olarak görünüyor, VSS FP testi negatif; Türkçe Windows VM'de bir tarama |
| 6 | Worker `recover` (Y4) | Panic enjekte eden bir test ile collector partial oluyor ve tarama devam ediyor |
| 7 | İfade düzeltmeleri (Y5) | Report assertion testleri; claim discipline kelimeleri için grep temiz |
| 8 | CI `-tags yara` + stub (O5) | CI'da yeni job yeşil; `GOOS=linux go vet -tags yara` hatası çözülmüş ya da açıkça dışlanmış |
| 9 | İzlenebilirlik ve `Validate` locator (O1, O2) | Collector başına bir PR; JSON'da yeni alanlar görünüyor |
| 10 | Correlation ölü kurallar + `DefaultEvidenceClass` (O3, O4) | Pozitif/negatif regresyon testleri |
| 11 | Doküman hizalama + lisans kararı (O12, Y7) | README/AGENTS ile kod uyumlu; lisans kararı yazılı |
| 12 | AGENTS.md sadeleştirme + skill dizini + yeni skill'ler (§5, §6) | Claude Code oturumunda skill listesinde `detection-change` görünüyor; AGENTS.md kısalmış |

Sıralama gerekçesi:
- 0–2: veri sızıntısı ve responder güvenliği, en ucuz ve en yüksek etkili işler.
- 3–7: ürünün çıktısının güvenilirliği (FP/TP ve coverage dürüstlüğü).
- 8–12: yapısal ve süreç iyileştirmeleri.

Büyük refactor önerilmiyor. Tek yapısal öneri olan LOLBin listesini tek kaynağa toplama (O8) sadece FP/TP
tutarlılığı gerekçesiyle var.
