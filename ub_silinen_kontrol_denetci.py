#!/usr/bin/env python3
"""
ub_silinen_kontrol_denetci.py — Blue Team / İkili Güvenlik Denetçisi (-O0 vs -O2 Disassembly Diff)
Yazar: expo

Bir C kaynak dosyasını veya önceden derlenmiş iki ELF ikilisini (-O0 ve -O2) otomatik
karşılaştırarak derleyici optimizasyonlarının (Undefined Behavior / Dead Store Elimination)
hangi fonksiyonlarda koşullu dallanma (security guard branch) veya bellek sıfırlama
(memset) çağrılarını sildiğini tespit eder.

Ek olarak ELF ikilisinin .comment bölümünü okuyarak derleyici parmak izini
(GCC / Clang sürümü) raporlar.

Kullanım:
    python3 ub_silinen_kontrol_denetci.py <kaynak.c> [--cc gcc] [--json]
    python3 ub_silinen_kontrol_denetci.py --diff <ikili_O0> <ikili_O2> [--json]
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

KOSULLU_DALLANMA_RE = re.compile(
    r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s+)+\s*(j(?:e|ne|z|nz|g|ge|l|le|a|ae|b|be|s|ns|o|no|c|nc))\b"
)
FONKSIYON_BASLIK_RE = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:")
CAGRI_VEYA_TAIL_RE = re.compile(r"\b(?:call|jmp)\b.*<([^>+]+)")
HATA_DONUS_RE = re.compile(r"\bmov\s+eax,\s*(0xfffffff[0-9a-f])\b")
SIFIRLAMA_YAZMA_RE = re.compile(r"\b(?:movaps|movups|movdqa|movdqu|rep\s+stos)\b.*(?:xmm|PTR)")

ATLANACAK_SEMBOLLER = {
    "_start",
    "_init",
    "_fini",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "__libc_csu_init",
    "__libc_csu_fini",
    "main",
}


def komut_calistir(komut: list[str]) -> str:
    sonuc = subprocess.run(komut, capture_output=True, text=True, check=False)
    if sonuc.returncode != 0:
        raise RuntimeError(
            f"Komut başarısız ({sonuc.returncode}): {' '.join(komut)}\n{sonuc.stderr.strip()}"
        )
    return sonuc.stdout


def elf_comment_parmak_izi(ikili: Path) -> list[str]:
    """ELF .comment bölümünden derleyici sürüm bilgisini çıkarır."""
    try:
        cikti = komut_calistir(["readelf", "-p", ".comment", str(ikili)])
    except (FileNotFoundError, RuntimeError):
        return []
    satirlar: list[str] = []
    for satir in cikti.splitlines():
        eslesme = re.search(r"\[\s*[0-9a-f]+\]\s+(.*)", satir)
        if eslesme:
            deger = eslesme.group(1).strip()
            if deger:
                satirlar.append(deger)
    return satirlar


def temel_fonksiyon_adi(sembol: str) -> str:
    """GCC constprop/isra soneklerini temizler (orn. foo.constprop.0 -> foo)."""
    return sembol.split(".", 1)[0]


def fonksiyon_profili_cikar(ikili: Path) -> dict[str, dict]:
    """objdump -d -M intel çıktısını ayrıştırıp dal, hata kodu ve çıkış temizliği profili üretir."""
    asm = komut_calistir(["objdump", "-d", "-M", "intel", str(ikili)])
    profiller: dict[str, dict] = {}
    aktif_fonk: str | None = None

    for satir in asm.splitlines():
        baslik = FONKSIYON_BASLIK_RE.match(satir)
        if baslik:
            ham_ad = baslik.group(1)
            ad = temel_fonksiyon_adi(ham_ad)
            if ad in ATLANACAK_SEMBOLLER or ad.startswith("_") or "@" in ham_ad:
                aktif_fonk = None
            else:
                aktif_fonk = ad
                profiller[aktif_fonk] = {
                    "komut_sayisi": 0,
                    "kosullu_dal": 0,
                    "hata_kodlari": set(),
                    "cagrilar": [],
                    "cikista_sifirlama_var": False,
                    "_son_islem_sonrasi_sifirlama": False,
                    "_ilk_cagri_goruldu": False,
                }
            continue

        if not aktif_fonk:
            continue

        prof = profiller[aktif_fonk]
        if re.match(r"^\s*[0-9a-f]+:\s+[0-9a-f]{2}", satir):
            prof["komut_sayisi"] += 1

        dal = KOSULLU_DALLANMA_RE.match(satir)
        if dal:
            prof["kosullu_dal"] += 1

        hata = HATA_DONUS_RE.search(satir)
        if hata:
            prof["hata_kodlari"].add(hata.group(1))

        cagri = CAGRI_VEYA_TAIL_RE.search(satir)
        if cagri:
            hedef = cagri.group(1)
            if "jmp" not in satir or "memset" in hedef or "bzero" in hedef or "sifirla" in hedef:
                prof["cagrilar"].append(hedef)
                if "memset" in hedef or "explicit_bzero" in hedef or "sifirla" in hedef:
                    if prof["_ilk_cagri_goruldu"]:
                        prof["_son_islem_sonrasi_sifirlama"] = True
                elif "strlen" not in hedef and "memcpy" not in hedef:
                    # Gerçek iş mantığı çağrısı görüldü; bundan sonraki sıfırlamayı izleyelim
                    prof["_ilk_cagri_goruldu"] = True
                    prof["_son_islem_sonrasi_sifirlama"] = False
        elif prof["_ilk_cagri_goruldu"] and SIFIRLAMA_YAZMA_RE.search(satir):
            prof["_son_islem_sonrasi_sifirlama"] = True

    for prof in profiller.values():
        prof["cikista_sifirlama_var"] = prof.pop("_son_islem_sonrasi_sifirlama")
        prof.pop("_ilk_cagri_goruldu")

    return profiller


def ikilileri_karsilastir(o0_yolu: Path, o2_yolu: Path) -> dict:
    o0_profil = fonksiyon_profili_cikar(o0_yolu)
    o2_profil = fonksiyon_profili_cikar(o2_yolu)
    parmak_izi = elf_comment_parmak_izi(o2_yolu)

    bulgular: list[dict] = []
    ortak_fonksiyonlar = sorted(set(o0_profil.keys()) & set(o2_profil.keys()))

    for fonk in ortak_fonksiyonlar:
        p0 = o0_profil[fonk]
        p2 = o2_profil[fonk]

        # 1) Tüm koşullu dalların sıfıra inmesi (kontrolün tamamen buharlaşması)
        if p0["kosullu_dal"] > 0 and p2["kosullu_dal"] == 0:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "SILINEN_GUVENLIK_DALI",
                    "fonksiyon": fonk,
                    "detay": (
                        f"Koşullu dallanma sayısı referansta {p0['kosullu_dal']} iken "
                        f"hedefte 0 oldu (TÜM KONTROLLER SİLİNDİ!)."
                    ),
                    "o0_komut": p0["komut_sayisi"],
                    "o2_komut": p2["komut_sayisi"],
                }
            )

        # 2) Negatif hata dönüş sabitlerinin (orn. -1=0xffffffff, -2=0xfffffffe) tamamen kaybolması
        kayip_kodlar = sorted(p0["hata_kodlari"] - p2["hata_kodlari"])
        for kod in kayip_kodlar:
            isaretli = int(kod, 16) - 0x100000000
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "SILINEN_HATA_DONUS_YOLU",
                    "fonksiyon": fonk,
                    "detay": (
                        f"Hata dönüş sabiti {kod} ({isaretli}) referans ikilide mevcutken "
                        f"optimize edilmiş ikiliden tamamen silindi!"
                    ),
                    "o0_komut": p0["komut_sayisi"],
                    "o2_komut": p2["komut_sayisi"],
                }
            )

        # 3) İş mantığı çağrısı sonrasındaki çıkış bellek temizliğinin (DSE) kaybolması
        if p0["cikista_sifirlama_var"] and not p2["cikista_sifirlama_var"]:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "DEAD_STORE_ELIMINATION_MEMSET",
                    "fonksiyon": fonk,
                    "detay": (
                        "Referans ikilide iş mantığı çağrısı sonrası çıkış bellek sıfırlaması "
                        "mevcutken optimize edilmiş ikilide tamamen silindi (DSE riski!)."
                    ),
                    "o0_komut": p0["komut_sayisi"],
                    "o2_komut": p2["komut_sayisi"],
                }
            )

    return {
        "o0_ikili": str(o0_yolu),
        "o2_ikili": str(o2_yolu),
        "derleyici_comment": parmak_izi,
        "incelenen_fonksiyon_sayisi": len(ortak_fonksiyonlar),
        "bulgular": bulgular,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="C Soyut Makinesi / UB Silinen Güvenlik Kontrolü Denetçisi (-O0 vs -O2)"
    )
    parser.add_argument("kaynak", nargs="?", type=Path, help="Derlenip denetlenecek .c dosyası")
    parser.add_argument(
        "--diff",
        nargs=2,
        metavar=("O0_BIN", "O2_BIN"),
        type=Path,
        help="Önceden derlenmiş iki ELF ikilisini doğrudan karşılaştır",
    )
    parser.add_argument("--cc", default="gcc", help="Kullanılacak C derleyicisi (varsayılan: gcc)")
    parser.add_argument("--json", action="store_true", help="Çıktıyı CI/CD uyumlu JSON ver")
    args = parser.parse_args()

    try:
        if args.diff:
            rapor = ikilileri_karsilastir(args.diff[0], args.diff[1])
        elif args.kaynak:
            if not args.kaynak.is_file():
                print(f"[-] Kaynak dosya bulunamadı: {args.kaynak}", file=sys.stderr)
                return 1
            with tempfile.TemporaryDirectory(prefix="ub_denetci_") as gecici:
                o0_bin = Path(gecici) / "hedef_O0"
                o2_bin = Path(gecici) / "hedef_O2"
                komut_calistir([args.cc, "-O0", "-std=c11", "-o", str(o0_bin), str(args.kaynak)])
                komut_calistir([args.cc, "-O2", "-std=c11", "-o", str(o2_bin), str(args.kaynak)])
                rapor = ikilileri_karsilastir(o0_bin, o2_bin)
        else:
            parser.error("Bir .c kaynak dosyası veya --diff O0_BIN O2_BIN parametresi verin.")
            return 1
    except RuntimeError as hata:
        print(f"[-] Denetim hatası: {hata}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(rapor, ensure_ascii=False, indent=2))
    else:
        print("=" * 78)
        print("BLUE TEAM / DERLEYİCİ GÜVENLİK DENETİMİ (-O0 vs -O2 DISASSEMBLY DIFF)")
        print("=" * 78)
        if rapor["derleyici_comment"]:
            print(f"[*] ELF .comment Parmak İzi : {', '.join(rapor['derleyici_comment'])}")
        print(f"[*] İncelenen Fonksiyon     : {rapor['incelenen_fonksiyon_sayisi']}")
        print(f"[*] Tespit Edilen Bulgu     : {len(rapor['bulgular'])}")
        print("-" * 78)
        if not rapor["bulgular"]:
            print("[+] Optimizasyon kaynaklı silinen güvenlik dalı veya memset tespit edilmedi.")
        for b in rapor["bulgular"]:
            print(f"[!] [{b['seviye']}] {b['kod']} -> {b['fonksiyon']}()")
            print(f"      {b['detay']} (Komut: -O0={b['o0_komut']} -> -O2={b['o2_komut']})")
        print("=" * 78)

    return 2 if rapor["bulgular"] else 0


if __name__ == "__main__":
    sys.exit(main())
