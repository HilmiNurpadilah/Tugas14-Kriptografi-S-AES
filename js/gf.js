/**
 * =============================================================
 * gf.js — Operasi Galois Field GF(2⁴) untuk S-AES
 * =============================================================
 * 
 * GF(2⁴) adalah field terbatas dengan 16 elemen (0-15).
 * Irreducible polynomial: x⁴ + x + 1 (biner: 10011)
 * 
 * Dua operasi utama:
 * 1. Penjumlahan = XOR
 * 2. Perkalian = perkalian polynomial + reduksi mod (x⁴+x+1)
 * 
 * Digunakan oleh: MixColumns dan InvMixColumns
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */


// Irreducible polynomial: x⁴ + x + 1
// Dalam biner: 10011 = 19 dalam desimal
// Digunakan untuk reduksi ketika hasil perkalian berderajat ≥ 4
const IRREDUCIBLE = 0b10011; // = 19


// ─────────────────────────────────────────────
// 1. gfAdd — Penjumlahan di GF(2⁴)
// ─────────────────────────────────────────────

/**
 * Penjumlahan dua elemen di GF(2⁴).
 * 
 * Di GF(2⁴), penjumlahan = XOR.
 * Mengapa? Karena koefisien polynomial hidup di GF(2) = {0,1},
 * dan 1+1 = 0 (mod 2), yang sama dengan operasi XOR.
 * 
 * Sifat penting:
 * - a ⊕ a = 0 (setiap elemen adalah invers dirinya sendiri)
 * - a ⊕ 0 = a (0 adalah identitas)
 * - Penjumlahan = Pengurangan di GF(2⁴)
 * 
 * @param {number} a - Elemen GF(2⁴) sebagai integer (0-15)
 * @param {number} b - Elemen GF(2⁴) sebagai integer (0-15)
 * @returns {number} Hasil penjumlahan (0-15)
 * 
 * Contoh:
 *   gfAdd(5, 12) → 9    // 0101 ⊕ 1100 = 1001
 *   gfAdd(11, 6) → 13   // 1011 ⊕ 0110 = 1101
 *   gfAdd(7, 7) → 0     // 0111 ⊕ 0111 = 0000
 */
export function gfAdd(a, b) {
    return a ^ b; // XOR bitwise
}


// ─────────────────────────────────────────────
// 2. gfMul — Perkalian di GF(2⁴)
// ─────────────────────────────────────────────

/**
 * Perkalian dua elemen di GF(2⁴) dengan reduksi mod (x⁴+x+1).
 * 
 * Algoritma: Shift-and-XOR (mirip perkalian biner "peasant multiplication")
 * 
 * Cara kerja:
 * 1. Inisialisasi result = 0
 * 2. Untuk setiap bit dari b (dari LSB ke MSB):
 *    a. Jika bit terkecil b = 1, maka result = result ⊕ a
 *    b. Geser a ke kiri 1 bit (a = a × x)
 *    c. Jika a ≥ 16 (derajat ≥ 4), reduksi: a = a ⊕ IRREDUCIBLE
 *    d. Geser b ke kanan 1 bit (pindah ke bit berikutnya)
 * 3. Ulangi sampai b = 0
 * 
 * Mengapa ini bekerja:
 * - Perkalian polynomial bisa dipecah berdasarkan bit-bit b
 * - Contoh: a × (x² + 1) = a × x² + a × 1 = (a << 2) ⊕ a
 * - Setiap shift ke kiri = kali x, dan kita reduksi jika derajat ≥ 4
 * 
 * @param {number} a - Elemen GF(2⁴) sebagai integer (0-15)
 * @param {number} b - Elemen GF(2⁴) sebagai integer (0-15)
 * @returns {number} Hasil perkalian (0-15)
 * 
 * Contoh:
 *   gfMul(4, 5) → 7     // x² × (x²+1) = x²+x+1
 *   gfMul(9, 13) → 15   // (x³+1) × (x³+x²+1) = x³+x²+x+1
 *   gfMul(1, 7) → 7     // 1 × anything = anything (identitas)
 *   gfMul(0, 7) → 0     // 0 × anything = 0
 */
export function gfMul(a, b) {
    let result = 0;

    // Proses setiap bit dari b (4 bit, jadi maksimal 4 iterasi)
    // Tapi kita pakai while agar berhenti begitu b = 0
    while (b > 0) {

        // Langkah a: Jika bit terkecil b = 1, tambahkan a ke result
        // (b & 1) mengambil bit paling kanan dari b
        if (b & 1) {
            result = result ^ a; // XOR = penjumlahan di GF(2⁴)
        }

        // Langkah b: Geser a ke kiri 1 bit (a = a × x)
        a = a << 1;

        // Langkah c: Jika a ≥ 16 (bit ke-4 = 1, artinya derajat ≥ 4),
        // reduksi dengan XOR irreducible polynomial
        if (a & 0b10000) { // Cek apakah bit ke-4 (dari kanan, mulai 0) = 1
            a = a ^ IRREDUCIBLE;
        }

        // Langkah d: Geser b ke kanan 1 bit (proses bit berikutnya)
        b = b >> 1;
    }

    return result;
}


// ─────────────────────────────────────────────
// Penjelasan Step-by-Step: gfMul(4, 5) = 7
// ─────────────────────────────────────────────
//
// a = 4 = 0100 (x²)
// b = 5 = 0101 (x² + 1)
// result = 0
//
// Iterasi 1:
//   b & 1 = 0101 & 0001 = 1 → result = 0 ⊕ 0100 = 0100
//   a << 1 = 0100 << 1 = 1000
//   a & 10000 = 0 → tidak perlu reduksi
//   b >> 1 = 0101 >> 1 = 0010
//
// Iterasi 2:
//   b & 1 = 0010 & 0001 = 0 → result tetap 0100
//   a << 1 = 1000 << 1 = 10000
//   a & 10000 = 1 → reduksi: a = 10000 ⊕ 10011 = 00011 = 0011
//   b >> 1 = 0010 >> 1 = 0001
//
// Iterasi 3:
//   b & 1 = 0001 & 0001 = 1 → result = 0100 ⊕ 0011 = 0111
//   a << 1 = 0011 << 1 = 0110
//   a & 10000 = 0 → tidak perlu reduksi
//   b >> 1 = 0001 >> 1 = 0000
//
// b = 0 → loop berhenti
// result = 0111 = 7 ✓
