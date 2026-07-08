/**
 * =============================================================
 * constants.js — Konstanta untuk Simplified AES (S-AES)
 * =============================================================
 * 
 * Semua nilai tetap yang digunakan algoritma S-AES dikumpulkan
 * di satu file agar mudah diverifikasi dan di-maintain.
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */


// ─────────────────────────────────────────────
// 1. S-Box — Tabel Substitusi (Enkripsi)
// ─────────────────────────────────────────────

/**
 * S-Box S-AES (4×4 = 16 entri)
 * 
 * Cara penggunaan:
 *   Input nibble = b3 b2 b1 b0
 *   Baris = b3 b2 (2 bit atas)
 *   Kolom = b1 b0 (2 bit bawah)
 *   Output = SBOX[baris][kolom]
 * 
 * Tabel:
 *          Kolom
 *          0    1    2    3
 * Baris 0 │  9    4    A    B │
 * Baris 1 │  D    1    8    5 │
 * Baris 2 │  6    2    0    3 │
 * Baris 3 │  C    E    F    7 │
 * 
 * Bisa juga diakses sebagai array linear:
 * Index:  0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F
 * Value:  9  4  A  B  D  1  8  5  6  2  0  3  C  E  F  7
 */
export const SBOX = [
    [0x9, 0x4, 0xA, 0xB],  // Baris 0
    [0xD, 0x1, 0x8, 0x5],  // Baris 1
    [0x6, 0x2, 0x0, 0x3],  // Baris 2
    [0xC, 0xE, 0xF, 0x7]   // Baris 3
];


// ─────────────────────────────────────────────
// 2. Inverse S-Box — Tabel Substitusi (Dekripsi)
// ─────────────────────────────────────────────

/**
 * Inverse S-Box S-AES (4×4 = 16 entri)
 * 
 * Properti: INV_SBOX[SBOX[x]] = x untuk semua x
 * 
 * Tabel:
 *          Kolom
 *          0    1    2    3
 * Baris 0 │  A    5    9    B │
 * Baris 1 │  1    7    8    F │
 * Baris 2 │  6    0    2    3 │
 * Baris 3 │  C    4    D    E │
 * 
 * Array linear:
 * Index:  0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F
 * Value:  A  5  9  B  1  7  8  F  6  0  2  3  C  4  D  E
 */
export const INV_SBOX = [
    [0xA, 0x5, 0x9, 0xB],  // Baris 0
    [0x1, 0x7, 0x8, 0xF],  // Baris 1
    [0x6, 0x0, 0x2, 0x3],  // Baris 2
    [0xC, 0x4, 0xD, 0xE]   // Baris 3
];


// ─────────────────────────────────────────────
// 3. RCON — Round Constants
// ─────────────────────────────────────────────

/**
 * Round constants untuk Key Expansion.
 * 
 * Format: 8-bit string (RCON nibble || 0000)
 * 
 * RCON1 = 10000000 → digunakan untuk menghitung w2
 * RCON2 = 00110000 → digunakan untuk menghitung w4
 * 
 * Asal usul:
 * - RCON1: round constant 1 = x^0 di GF(2⁴) = 0001 → nibble atas = 1000, bawah = 0000
 *   Sebenarnya: 1 dalam GF(2⁴) = 0001, diletakkan di posisi nibble atas → 10000000
 * - RCON2: round constant 2 di GF(2⁴) = 00110000
 */
export const RCON1 = '10000000';
export const RCON2 = '00110000';


// ─────────────────────────────────────────────
// 4. MixColumns Matrix
// ─────────────────────────────────────────────

/**
 * Matriks untuk MixColumns (enkripsi):
 * │ 1  4 │
 * │ 4  1 │
 * 
 * Perkalian dilakukan di GF(2⁴)
 */
export const MIX_MATRIX = [
    [1, 4],
    [4, 1]
];

/**
 * Matriks untuk InvMixColumns (dekripsi):
 * │ 9  2 │
 * │ 2  9 │
 * 
 * Properti: INV_MIX_MATRIX × MIX_MATRIX = Identity Matrix (di GF(2⁴))
 */
export const INV_MIX_MATRIX = [
    [9, 2],
    [2, 9]
];
