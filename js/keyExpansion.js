/**
 * =============================================================
 * keyExpansion.js — Key Expansion untuk Simplified AES (S-AES)
 * =============================================================
 * 
 * Key Expansion mengekspansi 16-bit key menjadi 3 round keys:
 *   K0 (16-bit) → Initial AddRoundKey
 *   K1 (16-bit) → Round 1
 *   K2 (16-bit) → Round 2
 * 
 * Proses:
 *   Key 16-bit → w0, w1 (langsung dari key)
 *               → w2, w3 (dihitung dari w0, w1)
 *               → w4, w5 (dihitung dari w2, w3)
 * 
 *   K0 = w0 || w1
 *   K1 = w2 || w3
 *   K2 = w4 || w5
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */

import { xor } from './utils.js';
import { subNibble } from './sbox.js';
import { RCON1, RCON2 } from './constants.js';


// ─────────────────────────────────────────────
// 1. rotWord — Rotasi Word (8-bit)
// ─────────────────────────────────────────────

/**
 * Merotasi dua nibble dalam satu word (8-bit).
 * 
 * Cara kerja:
 * - Input: N0 || N1 (8-bit = 2 nibble)
 * - Output: N1 || N0 (nibble ditukar posisinya)
 * 
 * Tujuan: Menambahkan difusi pada key schedule.
 *         Nibble yang tadinya di posisi kanan pindah ke kiri, dan sebaliknya.
 * 
 * @param {string} word - String biner 8-bit (contoh: "11110101")
 * @returns {string} String biner 8-bit yang sudah dirotasi (contoh: "01011111")
 * 
 * Contoh:
 *   rotWord("11110101") → "01011111"
 *            N0   N1      N1   N0
 *           1111 0101 → 0101 1111
 */
export function rotWord(word) {
    // Ambil nibble pertama (4 bit kiri)
    const n0 = word.substring(0, 4);
    // Ambil nibble kedua (4 bit kanan)
    const n1 = word.substring(4, 8);

    // Tukar posisi: N1 di depan, N0 di belakang
    return n1 + n0;
}


// ─────────────────────────────────────────────
// 2. subWord — Substitusi Word (8-bit)
// ─────────────────────────────────────────────

/**
 * Melakukan SubNibble pada kedua nibble dalam satu word (8-bit).
 * 
 * Cara kerja:
 * - Input: N0 || N1
 * - Proses: SubNibble(N0) || SubNibble(N1)
 * - Output: S(N0) || S(N1)
 * 
 * Tujuan: Menambahkan non-linearitas pada key schedule melalui S-Box.
 * 
 * @param {string} word - String biner 8-bit (contoh: "01011111")
 * @returns {string} String biner 8-bit hasil substitusi (contoh: "00010111")
 * 
 * Contoh:
 *   subWord("01011111")
 *           0101  1111
 *           S(5)  S(F)
 *           0001  0111    ← dari S-Box: 5→1, F→7
 *   Hasil: "00010111"
 */
export function subWord(word) {
    // Ambil nibble pertama dan kedua
    const n0 = word.substring(0, 4);
    const n1 = word.substring(4, 8);

    // SubNibble masing-masing melalui S-Box
    const sn0 = subNibble(n0);
    const sn1 = subNibble(n1);

    // Gabungkan kembali
    return sn0 + sn1;
}


// ─────────────────────────────────────────────
// 3. keyExpansion — Fungsi Utama Key Expansion
// ─────────────────────────────────────────────

/**
 * Mengekspansi 16-bit key menjadi 3 round keys (K0, K1, K2).
 * 
 * Proses lengkap:
 * 
 *   1. Pecah key menjadi w0 dan w1 (masing-masing 8-bit)
 *      w0 = key[0..7]
 *      w1 = key[8..15]
 * 
 *   2. Hitung w2 (untuk K1, byte kiri):
 *      w2 = w0 ⊕ RCON1 ⊕ SubWord(RotWord(w1))
 * 
 *   3. Hitung w3 (untuk K1, byte kanan):
 *      w3 = w2 ⊕ w1
 * 
 *   4. Hitung w4 (untuk K2, byte kiri):
 *      w4 = w2 ⊕ RCON2 ⊕ SubWord(RotWord(w3))
 * 
 *   5. Hitung w5 (untuk K2, byte kanan):
 *      w5 = w4 ⊕ w3
 * 
 *   6. Susun round keys:
 *      K0 = w0 || w1
 *      K1 = w2 || w3
 *      K2 = w4 || w5
 * 
 * @param {string} key16 - String biner 16-bit (key asli)
 * @returns {object} Object berisi seluruh data key expansion:
 *   {
 *     w0, w1, w2, w3, w4, w5,  // 6 sub-keys (8-bit each)
 *     K0, K1, K2,               // 3 round keys (16-bit each)
 *     steps: [...]               // Detail langkah untuk tampilan UI
 *   }
 * 
 * Contoh:
 *   keyExpansion("0100101011110101")
 *   → { w0: "01001010", w1: "11110101", w2: ..., K0: ..., K1: ..., K2: ... }
 */
export function keyExpansion(key16) {
    // ===== Langkah 1: Pecah key menjadi w0 dan w1 =====
    const w0 = key16.substring(0, 8);   // 8 bit kiri
    const w1 = key16.substring(8, 16);  // 8 bit kanan

    // ===== Langkah 2: Hitung w2 =====
    // w2 = w0 ⊕ RCON1 ⊕ SubWord(RotWord(w1))

    // 2a. RotWord(w1) — rotasi nibble pada w1
    const rotW1 = rotWord(w1);

    // 2b. SubWord(RotWord(w1)) — substitusi S-Box pada hasil rotasi
    const subRotW1 = subWord(rotW1);

    // 2c. RCON1 ⊕ SubWord(RotWord(w1))
    const rconXorSub1 = xor(RCON1, subRotW1);

    // 2d. w2 = w0 ⊕ (RCON1 ⊕ SubWord(RotWord(w1)))
    const w2 = xor(w0, rconXorSub1);

    // ===== Langkah 3: Hitung w3 =====
    // w3 = w2 ⊕ w1
    const w3 = xor(w2, w1);

    // ===== Langkah 4: Hitung w4 =====
    // w4 = w2 ⊕ RCON2 ⊕ SubWord(RotWord(w3))

    // 4a. RotWord(w3)
    const rotW3 = rotWord(w3);

    // 4b. SubWord(RotWord(w3))
    const subRotW3 = subWord(rotW3);

    // 4c. RCON2 ⊕ SubWord(RotWord(w3))
    const rconXorSub2 = xor(RCON2, subRotW3);

    // 4d. w4 = w2 ⊕ (RCON2 ⊕ SubWord(RotWord(w3)))
    const w4 = xor(w2, rconXorSub2);

    // ===== Langkah 5: Hitung w5 =====
    // w5 = w4 ⊕ w3
    const w5 = xor(w4, w3);

    // ===== Langkah 6: Susun Round Keys =====
    const K0 = w0 + w1;  // Key asli (untuk Initial AddRoundKey)
    const K1 = w2 + w3;  // Round key 1
    const K2 = w4 + w5;  // Round key 2

    // ===== Simpan detail langkah untuk UI =====
    const steps = [
        {
            label: 'Pecah Key',
            detail: `Key = ${key16}\nw0 = ${w0}\nw1 = ${w1}`
        },
        {
            label: 'Hitung w2',
            detail: [
                `RotWord(w1) = RotWord(${w1}) = ${rotW1}`,
                `SubWord(${rotW1}) = ${subRotW1}`,
                `RCON1 ⊕ SubWord(RotWord(w1)) = ${RCON1} ⊕ ${subRotW1} = ${rconXorSub1}`,
                `w2 = w0 ⊕ result = ${w0} ⊕ ${rconXorSub1} = ${w2}`
            ].join('\n')
        },
        {
            label: 'Hitung w3',
            detail: `w3 = w2 ⊕ w1 = ${w2} ⊕ ${w1} = ${w3}`
        },
        {
            label: 'Hitung w4',
            detail: [
                `RotWord(w3) = RotWord(${w3}) = ${rotW3}`,
                `SubWord(${rotW3}) = ${subRotW3}`,
                `RCON2 ⊕ SubWord(RotWord(w3)) = ${RCON2} ⊕ ${subRotW3} = ${rconXorSub2}`,
                `w4 = w2 ⊕ result = ${w2} ⊕ ${rconXorSub2} = ${w4}`
            ].join('\n')
        },
        {
            label: 'Hitung w5',
            detail: `w5 = w4 ⊕ w3 = ${w4} ⊕ ${w3} = ${w5}`
        },
        {
            label: 'Round Keys',
            detail: `K0 = w0 || w1 = ${K0}\nK1 = w2 || w3 = ${K1}\nK2 = w4 || w5 = ${K2}`
        }
    ];

    return {
        // Sub-keys (8-bit each)
        w0, w1, w2, w3, w4, w5,
        // Round keys (16-bit each)
        K0, K1, K2,
        // Detail intermediate values untuk RotWord/SubWord
        intermediate: {
            rotW1, subRotW1, rconXorSub1,
            rotW3, subRotW3, rconXorSub2
        },
        // Langkah-langkah untuk ditampilkan di UI
        steps
    };
}


// ─────────────────────────────────────────────
// Contoh Penggunaan & Verifikasi Manual
// ─────────────────────────────────────────────
//
// Key = 0100 1010 1111 0101
//        w0        w1
//
// ── Hitung w2 ──
// w1 = 11110101
// RotWord(w1) = 01011111
//   N0=1111, N1=0101 → N1||N0 = 0101 1111
//
// SubWord(01011111) = SubNibble(0101) || SubNibble(1111)
//   S-Box[01][01] = S-Box[1][1] = 1 = 0001
//   S-Box[11][11] = S-Box[3][3] = 7 = 0111
//   Hasil: 00010111
//
// RCON1 ⊕ SubWord(RotWord(w1))
//   10000000 ⊕ 00010111 = 10010111
//
// w2 = w0 ⊕ 10010111
//   01001010 ⊕ 10010111 = 11011101
//
// ── Hitung w3 ──
// w3 = w2 ⊕ w1 = 11011101 ⊕ 11110101 = 00101000
//
// ── Hitung w4 ──
// w3 = 00101000
// RotWord(w3) = 10000010
//   N0=0010, N1=1000 → N1||N0 = 1000 0010
//
// SubWord(10000010) = SubNibble(1000) || SubNibble(0010)
//   S-Box[10][00] = S-Box[2][0] = 6 = 0110
//   S-Box[00][10] = S-Box[0][2] = A = 1010
//   Hasil: 01101010
//
// RCON2 ⊕ SubWord(RotWord(w3))
//   00110000 ⊕ 01101010 = 01011010
//
// w4 = w2 ⊕ 01011010
//   11011101 ⊕ 01011010 = 10000111
//
// ── Hitung w5 ──
// w5 = w4 ⊕ w3 = 10000111 ⊕ 00101000 = 10101111
//
// ── Round Keys ──
// K0 = w0 || w1 = 01001010 11110101 = 0100101011110101
// K1 = w2 || w3 = 11011101 00101000 = 1101110100101000
// K2 = w4 || w5 = 10000111 10101111 = 1000011110101111
