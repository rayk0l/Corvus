# Windows 4625 → 4624: başarısız denemeler sonrası başarılı oturum

Tarih: 17 Aralık 2026 · Durum: tasarım (kod yok) · Kapsam: `eventlog_scanner` (Windows)

> **[Gerçek]** = kodda veya Microsoft dokümanında gördüm. **[Çıkarım]** = yorum. **[Doğrula]** = koda girmeden önce lab'da teyit edilmeli.

## 1. Neden

- **[Gerçek]** Bugün Windows'ta yalnızca 4625 sayılıyor (`failedLogonFinding`, `scanner_windows.go`): son 7 gün, en fazla 500 olay, ≥10 olayda ANOMALY. Sonradan gelen başarılı bir oturum hiç aranmıyor.
- **[Gerçek]** Linux/macOS tarafında karşılığı var: `SuccessAfterFailures` (`authparse.go`). Aynı IP'den bir başarısız denemeden **sonra** gelen başarılı giriş FORENSIC_TRACE üretir: Medium/65, ≥20 denemede High/75. Zaman damgası yoksa iz üretilmez (commit `20591c3`).
- Hedef: Windows'ta aynı soruyu sormak, ama hesap ve logon type bağlamıyla. Soru şu: "başarısız denemelerden sonra **aynı hesap**, **aynı kaynak IP**'den, **pencere içinde** oturum açtı mı?"

## 2. Gözlem → Yorum → Güven → Etki

| Aşama | İçerik |
|---|---|
| Observed Fact | Security 4625 kayıtları (hesap A, IP X, LogonType 3/10) ve ardından, en geç W dakika içinde, 4624 kaydı (hesap A, IP X, LogonType 3/10). RecordID ve TimeCreated değerleri bilinir |
| Interpretation | Başarısız denemelerin ardından aynı kaynaktan başarılı kimlik doğrulama oldu. Bu **ele geçirme demek değildir**: kullanıcı parolasını yanlış yazıp düzeltmiş olabilir |
| Confidence | Deneme sayısı, pencere darlığı ve logon type tutarlılığından gelir (eşikler §5) |
| Implication | FORENSIC_TRACE. Yalnızca High/≥75 olunca SUSPICIOUS olur (`core/verdict.go`). Remediation doğrulama ve kayıt koruma ile sınırlıdır; hesap kilitleme veya IP engelleme **önerilmez** |

Wording: "authenticated after N failed attempts". "Brute force succeeded" ya da "account compromised" yazılmaz.

## 3. Eşleştirme kuralı

- **Anahtar:** `(TargetDomainName\TargetUserName normalize, IpAddress)`. Hesap karşılaştırması case-insensitive yapılır. Hem UPN hem SAM biçimi gelirse ayrı hesap sayılır, ayrıca not düşülür. **[Doğrula: aynı hesap 4625'te UPN, 4624'te SAM olarak görünebilir mi]**
- **Sıra:** 4624.TimeCreated > en az bir eşleşen 4625.TimeCreated, **kesin büyük**. Eşit zaman "sonra" sayılmaz. `SystemTime` UTC olduğu için iki kanal karşılaştırılabilir: ikisi de Security log.
- **Pencere:** W varsayılan 60 dk. 4624'ten geriye doğru bakılır; yalnızca `[T4624 − W, T4624)` aralığındaki 4625'ler sayılır. W bir sabit (kod içinde) olarak başlar. Kullanıcıya açılması ayrı bir karar konusu.
- **IP:** `-`, boş, `127.0.0.1`, `::1` ve link-local adresler dışlanır. Yerel oturumda IP olmaz, bu yüzden korelasyon da olmaz.
- **Bir 4624, bir finding:** Aynı (hesap, IP) için ilk nitelikli 4624 raporlanır. Sonraki başarılı oturumlar `subsequent_successes` sayısında toplanır, yeni finding üretmez.

## 4. Filtreler

| Filtre | Kural | Gerekçe |
|---|---|---|
| Logon type | 4625 ve 4624'te yalnızca **3** (Network) ve **10** (RemoteInteractive) | Uzaktan kimlik doğrulama. 2/7/11 yerel konsol veya kilit ekranıdır, IP taşımaz |
| RDP + NLA | 4625 type 3 ardından 4624 type 10 eşleşmesine **izin verilir** | **[Doğrula]** NLA açıkken başarısız RDP denemesi type 3 olarak düşer, başarılı oturum ise type 10 (ve öncesinde type 3) üretir. Lab'da iki durumu da kaydet |
| Makine hesabı | `TargetUserName` `$` ile bitiyorsa dışla | Bilgisayar hesapları sürekli network logon yapar |
| Well-known SID | `S-1-5-18/19/20`, `ANONYMOUS LOGON`, `DWM-*`, `UMFD-*` dışla | Sistem/servis oturumları |
| Domain servis hesapları | **Dışlanmaz.** Details'e `account_kind: unknown` yazılır | Hangi hesabın servis hesabı olduğunu endpoint'ten güvenilir şekilde bilemeyiz. Kullanıcı allowlist'i ayrı bir karar konusu |
| 4625 Status/SubStatus | Details'te kod dağılımı tutulur: `0xC000006A` yanlış parola, `0xC0000064` olmayan hesap, `0xC0000234` kilitli | Sınıfı değiştirmez. "Olmayan hesap" denemeleri ile sonradan başarılı olan hesap aynı anahtara düşmez, zaten eşleşmez |

## 5. Hangi eşikte FORENSIC_TRACE

Linux'la hizalı. Sınıf ve risk değerleri mevcut enum'lardan seçildi:

| Koşul (pencere W içinde, aynı hesap+IP, sıra doğru) | Sınıf | Risk / Conf | Verdict etkisi |
|---|---|---|---|
| 1–4 başarısız → başarılı | — (finding yok) | — | Parola yazım hatası gürültüsü. Linux ≥1'de çalışıyor, Windows'ta hesap anahtarı daha dar olduğu için alt sınır 5. **Açık karar:** Linux'u da 5'e çekmek ayrı bir kalibrasyon işi (`fp-calibration-baseline`) |
| ≥5 başarısız → başarılı | FORENSIC_TRACE | Medium / 65 | Yok (Medium) |
| ≥20 başarısız → başarılı | FORENSIC_TRACE | High / 75 | SUSPICIOUS |
| Zaman damgası okunamayan veya sırası kurulamayan olay | — | — | Sayılmaz. Coverage notu olarak yazılır |
| Başarısız denemeler var, başarılı yok | Mevcut 4625 ANOMALY | değişmez | Yok |

Korelasyon kapısı (`detection-change`): iki olay **aynı sensör** (Security log), ama farklı ve sıralı iki eylem (deneme ve oturum). Bu bir `correlator.go` kuralı **değil**, tek collector içinde tek bir gözlem. Bu yüzden `TestCorrelationRulesMatchProducerSemantics` etkilenmez.

## 6. Hacim ve read-only toplama maliyeti

- **[Gerçek]** Sorgular `wevtutil qe` ile `collectorutil.SystemCommand` üzerinden gidiyor. Her sorgu `/c:` ile sınırlı ve 45 sn timeout'lu; çıktı 64 MiB'de kesiliyor. Her çağrı Corvus'un kendi 4688/Prefetch izini bırakır.
- **[Çıkarım]** 4624 hacmi 4625'ten kat kat büyüktür: DC, dosya sunucusu ve RDS hostlarında saatte binlerce olay olabilir. 4624'ü 7 gün boyunca filtresiz çekmek bütçeyi aşar.
- **Strateji (iki aşama, yeni sorgu sayısı: 1):**
  1. Mevcut 4625 sorgusu korunur. Sonuçtan ≥5 denemesi olan `(hesap, IP)` çiftleri çıkarılır, en çok N=20 IP.
  2. **Tek** 4624 sorgusu XPath'te EventData filtresiyle sınırlanır: `EventID=4624`, zaman penceresi, `LogonType` 3 veya 10 ve `IpAddress` ∈ {aşama 1 IP'leri}. **[Doğrula]** Event log XPath'inin `EventData[Data[@Name='IpAddress']='…']` biçimini desteklediği ve 20 IP'lik bir sorgunun uzunluk sınırına takılmadığı hedef OS'te teyit edilmeli. Desteklenmiyorsa 4624 sorgusu yalnızca LogonType ile filtrelenir, limit 2000 olur ve IP eşleştirmesi bellekte yapılır.
- **Coverage (asla negatif sonuç değildir):**
  - 4625 limiti (500) dolduysa en eski denemeler kapsam dışında kalır: `PartialCoverageError(false, …)`.
  - 4624 sorgusu limite ulaştıysa ya da hata verdiyse "başarılı oturum **aranamadı**" yazılır, "bulunamadı" yazılmaz.
  - Aşama 1 boşsa 4624 sorgusu hiç çalışmaz. Details'e `success_lookup: not_needed` yazılır.
- **Gizlilik:** Hesap adı ve IP zaten mevcut 4625 finding'inde var. Komut satırı veya parola içeriği yok. WorkstationName yalnızca Details'e yazılır, başlığa girmez.

## 7. Test planı

| # | Fixture (evt dizisi) | Beklenen |
|---|---|---|
| 1 | 6× 4625 (A, X, type 3) → 4624 (A, X, type 3), 10 dk sonra | 1 FORENSIC_TRACE, Medium/65, `failures=6`, RawObservationID = 4624 kaydı |
| 2 | 25× 4625 → 4624 (aynı A, X) | High/75; `Assess` → SUSPICIOUS |
| 3 | 4624 (A, X) → ardından 6× 4625 | finding yok |
| 4 | 6× 4625 (A, X) → 4624 (B, X) | finding yok (hesap farklı) |
| 5 | 6× 4625 (A, X) → 4624 (A, Y) | finding yok (IP farklı) |
| 6 | 6× 4625 → 4624, 90 dk sonra (W=60) | finding yok |
| 7 | 6× 4625 type 3 → 4624 type 10 (RDP/NLA) | 1 finding (NLA eşleşmesine izin) |
| 8 | 6× 4625 type 2 → 4624 type 2 | finding yok (logon type filtresi) |
| 9 | `HOST$` hesabı ve `ANONYMOUS LOGON` | finding yok |
| 10 | `IpAddress = "-"` / `::1` | finding yok |
| 11 | TimeCreated parse edilemiyor | FORENSIC_TRACE yok; coverage notu |
| 12 | 4624 ile son 4625 aynı milisaniyede | finding yok (kesin sıra) |
| 13 | 4624 sorgusu hata veriyor | `PartialCoverageError`, mevcut 4625 ANOMALY korunur |
| 14 | 4625 sonucu limit (500) dolu | partial coverage + eşleşen finding yine üretilir |
| 15 | Wording | Başlık/açıklamada "compromised", "brute force succeeded" yok; remediation'da "block/disable/lock" yok |
| 16 | `Validate()` | Her FORENSIC_TRACE'te RawObservationID veya `source_log` var |

Lab doğrulaması (koddan sonra, merge'den önce): Windows Server VM'de SMB (type 3) ve RDP/NLA (type 10) ile yanlış parola, ardından doğru parola denenir. Gerçek 4625/4624 XML'i fixture olarak alınır; IP ve hesap anonimleştirilir.

## 8. Açık kararlar (sahibine ait)

1. Pencere W ve alt eşik (5): sabit mi kalsın, `--` flag'i olsun mu?
2. Domain servis hesabı allowlist'i: config mi, hiç olmasın mı?
3. Password spray varyantı (tek IP, çok hesap, biri başarılı): bu tasarımın dışında. Ayrı finding olarak ele alınmalı.
4. Linux alt eşiği (≥1) Windows'la (≥5) hizalansın mı?
