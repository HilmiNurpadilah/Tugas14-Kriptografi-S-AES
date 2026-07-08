/**
 * =============================================================
 * sbox.js — Operasi S-Box untuk Simplified AES (S-AES)
 * =============================================================
 * 
 * S-Box (Substitution Box) melakukan substitusi non-linear
 * pada setiap nibble (4-bit). Ini adalah satu-satunya operasi
 * non-linear di S-AES, memberikan properti CONFUSION.
 * 
 * Digunakan oleh:
 * - keyExpansion.js (SubWord)
 * - saes.js (SubNibbles, InvSubNibbles)
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */

import { SBOX, INV_SBOX } from './constants.js';
import { nibbleToInt, intToNibble } from './utils.js';


// ─────────────────────────────────────────────
// 1. subNibble — Substitusi S-Box (Enkripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan substitusi satu nibble menggunakan S-Box.
 * 
 * Cara kerja:
 * 1. Ambil nibble 4-bit: b3 b2 b1 b0
 * 2. Baris = 2 bit atas (b3 b2) → nilai 0-3
 * 3. Kolom = 2 bit bawah (b1 b0) → nilai 0-3
 * 4. Output = SBOX[baris][kolom]
 * 
 * @param {string} nibble - String biner 4-bit (contoh: "1011")
 * @returns {string} String biner 4-bit hasil substitusi (contoh: "0011")
 * 
 * Contoh:
 *   subNibble("0000") → "1001" (0 → 9)
 *   subNibble("0101") → "0001" (5 → 1)
 *   subNibble("1011") → "0011" (B → 3)
 *   subNibble("1111") → "0111" (F → 7)
 */
export function subNibble(nibble) {
    // Konversi nibble biner ke integer (0-15)
    const value = nibbleToInt(nibble);

    // Ambil 2 bit atas sebagai baris: geser kanan 2 posisi
    // Contoh: 1011 >> 2 = 10 = 2
    const row = (value >> 2) & 0x3;

    // Ambil 2 bit bawah sebagai kolom: mask dengan 0011
    // Contoh: 1011 & 0011 = 11 = 3
    const col = value & 0x3;

    // Lookup di tabel S-Box
    const result = SBOX[row][col];

    // Konversi kembali ke string biner 4-bit
    return intToNibble(result);
}


// ─────────────────────────────────────────────
// 2. invSubNibble — Substitusi Inverse S-Box (Dekripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan substitusi satu nibble menggunakan Inverse S-Box.
 * 
 * Cara kerja identik dengan subNibble, tapi menggunakan tabel INV_SBOX.
 * 
 * Properti penting:
 *   invSubNibble(subNibble(x)) = x  untuk semua x
 *   → Inverse S-Box membatalkan efek S-Box
 * 
 * @param {string} nibble - String biner 4-bit
 * @returns {string} String biner 4-bit hasil substitusi inverse
 * 
 * Contoh:
 *   invSubNibble("1001") → "0000" (9 → 0)  ← kebalikan dari subNibble("0000")="1001"
 *   invSubNibble("0001") → "0101" (1 → 5)  ← kebalikan dari subNibble("0101")="0001"
 *   invSubNibble("0011") → "1011" (3 → B)  ← kebalikan dari subNibble("1011")="0011"
 */
export function invSubNibble(nibble) {
    const value = nibbleToInt(nibble);

    // 2 bit atas = baris, 2 bit bawah = kolom
    const row = (value >> 2) & 0x3;
    const col = value & 0x3;

    // Lookup di tabel Inverse S-Box
    const result = INV_SBOX[row][col];

    return intToNibble(result);
}
