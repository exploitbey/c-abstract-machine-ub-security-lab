/*
 * null_silme.c — Dereference Sonrası NULL Kontrolünün Silinmesi (CVE-2009-1897 Deseni)
 * Yazar: expo
 *
 * Bir işaretçi (pointer) NULL kontrolünden önce dereference edilirse (*p),
 * C Soyut Makinesi p'nin asla NULL olamayacağını varsayar (çünkü NULL dereference UB'dir).
 * Optimizasyon aşamasında "if (!p) return -1;" kontrolü ikili dosyadan tamamen silinir.
 *
 * Derleme karşılaştırması:
 *   gcc -O0 -std=c11 -Wall -Wextra -o null_O0 null_silme.c
 *   gcc -O2 -std=c11 -Wall -Wextra -o null_O2 null_silme.c
 *   gcc -O2 -fno-delete-null-pointer-checks -std=c11 -Wall -Wextra -o null_korumali null_silme.c
 */

#include <stdio.h>

typedef struct {
    int oturum_id;
    int yetki_seviyesi;
} KullaniciOturumu;

/*
 * ZAFİYETLİ DESEN (Linux Kernel TUN sürücüsü CVE-2009-1897 mimarisi):
 * 'yetki_seviyesi' alanı NULL kontrolünden önce okunduğu için GCC -O2 alttaki
 * (!oturum) kontrolünü ve -1 dönüş yolunu ikili dosyadan tamamen SİLER!
 */
__attribute__((noinline))
int yetki_oku_zafiyetli(const KullaniciOturumu *oturum) {
    int yetki = oturum->yetki_seviyesi; /* Önce dereference! */

    if (!oturum) {                      /* -O2 ile derlenince bu dal TAMAMEN YOK OLUR */
        return -1;
    }
    return yetki;
}

/*
 * GÜVENLİ DESEN:
 * İşaretçi geçerliliği her zaman ilk bellek erişiminden ÖNCE doğrulanmalıdır.
 */
__attribute__((noinline))
int yetki_oku_guvenli(const KullaniciOturumu *oturum) {
    if (!oturum) {
        return -1;
    }
    return oturum->yetki_seviyesi;
}

int main(void) {
    KullaniciOturumu ornek = { .oturum_id = 42, .yetki_seviyesi = 3 };
    KullaniciOturumu *volatile gecersiz = NULL;

    printf("[*] Normal nesne (zafiyetli fonksiyon): yetki=%d\n", yetki_oku_zafiyetli(&ornek));
    printf("[*] Normal nesne (guvenli fonksiyon)  : yetki=%d\n", yetki_oku_guvenli(&ornek));
    printf("[*] NULL gonderimi (guvenli fonksiyon): donus=%d\n", yetki_oku_guvenli(gecersiz));
    printf("[i] Zafiyetli fonksiyondaki NULL kontrolunun silindigini 'objdump -d -M intel' ile gorun.\n");
    return 0;
}
