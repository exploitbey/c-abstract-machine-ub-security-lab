/*
 * tasima_kontrolu.c — İşaretli Tam Sayı Taşması (UB) ve Silinen Güvenlik Kontrolleri Labı
 * Yazar: expo
 *
 * C Soyut Makinesi'nde işaretli (signed) tam sayı taşması Tanımsız Davranış (UB) olduğu için
 * derleyici optimize ederken "boyut + 1 her zaman boyut'tan büyüktür" teoremini kanıtlar ve
 * taşma koruma dalını (branch) ikili dosyadan tamamen siler.
 *
 * Derleme karşılaştırması:
 *   gcc -O0 -std=c11 -Wall -Wextra -o tasima_O0 tasima_kontrolu.c
 *   gcc -O2 -std=c11 -Wall -Wextra -o tasima_O2 tasima_kontrolu.c
 *   gcc -O2 -fwrapv -std=c11 -Wall -Wextra -o tasima_wrapv tasima_kontrolu.c
 */

#include <limits.h>
#include <stddef.h>
#include <stdio.h>

#define HAVUZ_KAPASITESI 256

/*
 * ZAFİYETLİ KONTROL #1:
 * 'boyut' işaretli int olduğu için derleyici (boyut + 1)'in asla taşmayacağını varsayar.
 * GCC 15 -O2 altında fonksiyon doğrudan "mov eax, 1 ; ret" haline indirgenir!
 */
__attribute__((noinline))
int boyut_tasima_kontrol_zafiyetli(int boyut) {
    if (boyut > boyut + 1) {
        return 0; /* Taşma yakalandı (Derleyici bunu -O2'de SİLER!) */
    }
    return 1;
}

/*
 * ZAFİYETLİ KONTROL #2 (Gerçek Dünya Paket Birleştirme Deseni):
 * l1 ve l2 negatif değilse ve işaretli toplama taşmazsa, (l1 + l2) < l1 asla doğru olamaz.
 * GCC 15'in gelişmiş değer aralığı analizi (VRP / Ranger) -2 dönüş yolunu tamamen siler.
 * Güvenli test için memcpy yapmıyoruz; -2 yerine 0 dönmesi korumanın buharlaştığını kanıtlar!
 */
__attribute__((noinline))
int paket_birlestir_zafiyetli(int l1, int l2) {
    if (l1 < 0) return -1;
    if (l2 < 0) return -1;

    int toplam = l1 + l2;
    if (toplam < l1) return -2;                 /* Taşma koruması (UB'ye dayanıyor!) */
    if (toplam > HAVUZ_KAPASITESI) return -3;   /* Kapasite sınırı (sarmalanan negatif değer buradan geçer!) */

    return 0;
}

/*
 * GÜVENLİ ÇÖZÜM:
 * Asla taşma üretip sonucu test etme! İşlemi yapmadan önce __builtin_add_overflow()
 * veya operand sınır kontrolü (l1 > INT_MAX - l2) kullan.
 */
__attribute__((noinline))
int paket_birlestir_guvenli(int l1, int l2) {
    int toplam = 0;

    if (l1 < 0 || l2 < 0) return -1;
    if (__builtin_add_overflow(l1, l2, &toplam)) return -2;
    if ((size_t)toplam > HAVUZ_KAPASITESI) return -3;

    return 0;
}

int main(void) {
    /* Derleyicinin main içinde sabit katlama (constant folding) yapmaması için volatile */
    volatile int maks = INT_MAX;
    volatile int parca1 = 100;

    printf("[*] Test 1 — boyut_tasima_kontrol_zafiyetli(INT_MAX=%d)\n", (int)maks);
    printf("    Donus degeri: %d (0 = tasma yakalandi, 1 = kontrol SILINDI!)\n",
           boyut_tasima_kontrol_zafiyetli(maks));

    printf("[*] Test 2 — paket_birlestir_zafiyetli(%d, INT_MAX)\n", (int)parca1);
    printf("    Donus degeri: %d (-2 = tasma engellendi, 0 = koruma BUHARLASTI!)\n",
           paket_birlestir_zafiyetli(parca1, maks));

    printf("[*] Test 3 — paket_birlestir_guvenli(%d, INT_MAX)\n", (int)parca1);
    printf("    Donus degeri: %d (-2 = her optimizasyonda guvenle engellendi)\n",
           paket_birlestir_guvenli(parca1, maks));

    return 0;
}
