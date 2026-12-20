/*
 * anahtar_silme_dse.c — Dead Store Elimination (DSE) ile Silinen Kriptografik Bellek Temizliği
 * Yazar: expo
 *
 * Kriptografik uygulamalarda hassas anahtarlar iş bitince memset() ile sıfırlanır.
 * Ancak yerel tampon (stack buffer) fonksiyon çıkışında bir daha okunmadığı için
 * GCC/Clang -O2 altında "as-if" kuralıyla memset() çağrısını ÖLÜ YAZMA (Dead Store)
 * sayıp tamamen SİLER! Hassas anahtar yığında (stack RAM) açık metin olarak kalır.
 *
 * Derleme karşılaştırması:
 *   gcc -O0 -std=c11 -Wall -Wextra -o dse_O0 anahtar_silme_dse.c
 *   gcc -O2 -std=c11 -Wall -Wextra -o dse_O2 anahtar_silme_dse.c
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ANAHTAR_BOYUTU 64

__attribute__((noinline))
static uint8_t basit_ozet_hesapla(const uint8_t *veri, size_t uzunluk) {
    uint8_t sonuc = 0;
    for (size_t i = 0; i < uzunluk; i++) {
        sonuc ^= veri[i];
    }
    return sonuc;
}

/*
 * ZAFİYETLİ TEMİZLİK:
 * Çıkıştaki memset(gizli_anahtar, 0, sizeof(gizli_anahtar)) çağrısından sonra tampon
 * okunmadığı için GCC -O2 bu sıfırlama işlemini ikili dosyadan tamamen SİLER!
 */
__attribute__((noinline))
uint8_t islem_yap_zafiyetli(const char *parola) {
    uint8_t gizli_anahtar[ANAHTAR_BOYUTU];
    size_t n = strlen(parola);
    if (n > sizeof(gizli_anahtar)) n = sizeof(gizli_anahtar);

    memset(gizli_anahtar, 0, sizeof(gizli_anahtar));
    memcpy(gizli_anahtar, parola, n);

    uint8_t ozet = basit_ozet_hesapla(gizli_anahtar, sizeof(gizli_anahtar));

    /* Derleyici bunu -O2'de "gözlemlenebilir etkisi yok" diyerek SİLER! */
    memset(gizli_anahtar, 0, sizeof(gizli_anahtar));
    return ozet;
}

/*
 * GÜVENLİ TEMİZLİK (C11 Taşınabilir volatile + bellek bariyeri):
 * volatile erişimler C Soyut Makinesi'nde "gözlemlenebilir davranış" (observable behavior)
 * sayıldığı için derleyici bu sıfırlama döngüsünü asla silemez.
 * (Linux/glibc ortamında explicit_bzero() da tercih edilebilir.)
 */
__attribute__((noinline))
static void guvenli_bellek_sifirla(void *hedef, size_t boyut) {
    volatile unsigned char *p = (volatile unsigned char *)hedef;
    while (boyut--) {
        *p++ = 0;
    }
    __asm__ __volatile__("" : : "r"(hedef) : "memory");
}

__attribute__((noinline))
uint8_t islem_yap_guvenli(const char *parola) {
    uint8_t gizli_anahtar[ANAHTAR_BOYUTU];
    size_t n = strlen(parola);
    if (n > sizeof(gizli_anahtar)) n = sizeof(gizli_anahtar);

    memset(gizli_anahtar, 0, sizeof(gizli_anahtar));
    memcpy(gizli_anahtar, parola, n);

    uint8_t ozet = basit_ozet_hesapla(gizli_anahtar, sizeof(gizli_anahtar));

    /* -O2 / -O3 altında bile ikili dosyada kesin olarak korunur */
    guvenli_bellek_sifirla(gizli_anahtar, sizeof(gizli_anahtar));
    return ozet;
}

int main(void) {
    const char *test_anahtar = "THT_GIZLI_OTURUM_ANAHTARI_2026_ORNEK_VERI";

    uint8_t r1 = islem_yap_zafiyetli(test_anahtar);
    uint8_t r2 = islem_yap_guvenli(test_anahtar);

    printf("[*] Zafiyetli fonksiyon ozeti : 0x%02X (Cikis memset'i -O2'de silindi!)\n", r1);
    printf("[*] Guvenli fonksiyon ozeti   : 0x%02X (volatile sifirlama korundu)\n", r2);
    return 0;
}
