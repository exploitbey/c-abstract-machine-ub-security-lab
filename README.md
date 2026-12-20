# C Soyut Makinesi, Tanımsız Davranış (UB) Optimizasyon Tuzakları ve İkili Güvenlik Denetimi

**Yazar:** expo  
**Repo:** https://github.com/exploitbey/c-abstract-machine-ub-security-lab

Bu laboratuvar; yazdığınız C kaynak kodunun neden doğrudan işlemciye değil önce **C Soyut Makinesi (Abstract Machine)** teoremlerine tabi tutulduğunu, **Tanımsız Davranış (Undefined Behavior — UB)** ile **"as-if" kuralı** birleştiğinde **GCC 15.2.0**'ın kaynak kodda açıkça görünen güvenlik kontrollerini ikili dosyadan (`-O2`) nasıl tamamen sildiğini ve **Blue Team / Güvenlik Denetçilerinin** bu sessiz kayıpları **`objdump` disassembly fark analizi** ile nasıl yakalayacağını uçtan uca gösterir.

**Test Ortamı:** `GCC 15.2.0 (Debian 15.2.0-7)` · `GNU objdump 2.45` · `x86_64 Linux`

---

## Mimari ve Laboratuvar Modülleri

### 1. İşaretli Tam Sayı Taşması ve Silinen Taşma Kontrolleri (`tasima_kontrolu.c`)
- `boyut > boyut + 1` ve `(l1 + l2) < l1` gibi UB'ye dayalı taşma kontrollerinin **`-O2`** altında GCC 15.2.0'ın değer aralığı analizi (VRP) tarafından nasıl buharlaştırıldığını gösterir.
- **`-fwrapv`** ve **`__builtin_add_overflow()`** ile taşınabilir güvenli çözümü karşılaştırır.

### 2. Dereference Sonrası `NULL` Kontrolünün Silinmesi (`null_silme.c`)
- Linux çekirdeğindeki klasik **CVE-2009-1897** desenini modeller.
- `oturum->yetki_seviyesi` okunduktan sonra yapılan `if (!oturum)` kontrolünün `-O2` altında nasıl silindiğini ve `-fno-delete-null-pointer-checks` bayrağının etkisini gösterir.

### 3. Dead Store Elimination (DSE) ile Silinen Kriptografik `memset` (`anahtar_silme_dse.c`)
- Fonksiyon çıkışında okunmayan gizli anahtar tamponundaki `memset()` çağrısının `-O2` altında nasıl **ölü yazma** sayılarak silindiğini kanıtlar.
- C11 taşınabilir `volatile` döngüsü + bellek bariyeri (`guvenli_bellek_sifirla`) ile güvenli silme yöntemini sunar.

### 4. Strict Aliasing ve Type Punning Tuzağı (`strict_aliasing_lab.c`)
- Aynı bellek adresine `uint32_t*` ve `uint16_t*` üzerinden erişildiğinde `-O2`'nin neden güncellenen RAM değerini okumayıp eski yazmaç değerini döndürdüğünü gösterir.
- `memcpy()` ve `-fno-strict-aliasing` ile güvenli davranışı kıyaslar.

### 5. Blue Team / İkili Güvenlik Denetçisi (`ub_silinen_kontrol_denetci.py`)
- ELF `.comment` bölümünden derleyici sürüm parmak izini çıkarır.
- `-O0` ve `-O2` ikililerini `objdump -d -M intel` ile fonksiyon bazında karşılaştırarak silinen koşullu dallanma (`SILINEN_GUVENLIK_DALI`) ve silinen `memset` (`DEAD_STORE_ELIMINATION_MEMSET`) vakalarını yakalar.
- CI/CD entegrasyonu için `--json` çıktı desteği sunar ve bulgu tespit ettiğinde maskelemeden çıkış kodu **`2`** döner.

---

## Hızlı Başlangıç

```bash
# Tüm -O0, -O2 ve korumalı ikilileri derle
make all

# Tüm çalışma zamanı farklarını gözlemle
make run

# UndefinedBehaviorSanitizer (UBSan) ile çalışma zamanı tespiti
make ubsan

# Kritik fonksiyonların x86_64 disassembly çıktısını incele
make asm-diff

# Blue Team denetçisini çalıştır (bulgu varsa exit code 2 döner)
python3 ub_silinen_kontrol_denetci.py --diff tasima_O0 tasima_O2
python3 ub_silinen_kontrol_denetci.py --diff null_O0 null_O2
python3 ub_silinen_kontrol_denetci.py --diff dse_O0 dse_O2
```

---

## Dosyalar

| Dosya | Açıklama |
| :--- | :--- |
| `tasima_kontrolu.c` | İşaretli tam sayı taşması (UB), GCC 15 VRP analizi ve `__builtin_add_overflow` çözümü |
| `null_silme.c` | Dereference sonrası silinen `NULL` kontrolü (CVE-2009-1897 deseni) |
| `anahtar_silme_dse.c` | Dead Store Elimination (DSE) ile uçan `memset` ve `volatile` güvenli silme |
| `strict_aliasing_lab.c` | Strict Aliasing ihlali (RAM vs yazmaç çakışması) ve `memcpy` çözümü |
| `ub_silinen_kontrol_denetci.py` | ELF `.comment` parmak izi ve `-O0` vs `-O2` disassembly fark denetçisi |
| `Makefile` | Derleme, çalışma, UBSan, assembly diff ve denetim hedefleri |

---

*Bu çalışma tamamen derleyici güvenliği, ikili denetim (binary auditing) ve eğitim amacıyla hazırlanmıştır.*
