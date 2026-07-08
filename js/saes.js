/**
 * =============================================================
 * saes.js — Implementasi Algoritma Utama S-AES
 * =============================================================
 * 
 * File ini berisi fungsi-fungsi transformasi state matrix 2x2:
 * 1. SubNibbles / InvSubNibbles (Substitusi S-Box)
 * 2. ShiftRows / InvShiftRows (Pergeseran Baris)
 * 3. MixColumns / InvMixColumns (Pencampuran Kolom)
 * 4. AddRoundKey (XOR State dengan Round Key)
 * 
 * Serta fungsi utama:
 * - encrypt(plaintext, key)
 * - decrypt(ciphertext, key)
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */

import { subNibble, invSubNibble } from './sbox.js';
import { copyMatrix, nibbleToInt, intToNibble, xor, toStateMatrix, fromStateMatrix } from './utils.js';
import { gfAdd, gfMul } from './gf.js';
import { keyExpansion } from './keyExpansion.js';



// ─────────────────────────────────────────────
// 1. subNibbles — Substitusi seluruh State Matrix (Enkripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan substitusi S-Box pada setiap nibble di dalam state matrix 2x2.
 * 
 * Cara kerja:
 * - Menerima input matriks 2x2 (4 nibble biner)
 * - Mengembalikan matriks baru 2x2 hasil substitusi setiap elemennya
 * - Memanfaatkan fungsi `subNibble` dari sbox.js
 * 
 * Hubungan State:
 *   Sebelum:                   Sesudah:
 *   │ S00   S01 │             │ S(S00)   S(S01) │
 *   │ S10   S11 │    ───►     │ S(S10)   S(S11) │
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @returns {string[][]} Matrix 2x2 baru setelah substitusi S-Box
 */
export function subNibbles(state) {
    // Buat salinan state matrix agar tidak merusak data asli
    const newState = copyMatrix(state);

    // Substitusi baris 0
    newState[0][0] = subNibble(state[0][0]); // Kiri atas
    newState[0][1] = subNibble(state[0][1]); // Kanan atas

    // Substitusi baris 1
    newState[1][0] = subNibble(state[1][0]); // Kiri bawah
    newState[1][1] = subNibble(state[1][1]); // Kanan bawah

    return newState;
}

// ─────────────────────────────────────────────
// 2. invSubNibbles — Substitusi Inverse seluruh State Matrix (Dekripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan substitusi Inverse S-Box pada setiap nibble di dalam state matrix 2x2.
 * 
 * Cara kerja:
 * - Identik dengan subNibbles, tetapi menggunakan fungsi `invSubNibble`
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @returns {string[][]} Matrix 2x2 baru setelah substitusi Inverse S-Box
 */
export function invSubNibbles(state) {
    const newState = copyMatrix(state);

    // Substitusi Inverse baris 0
    newState[0][0] = invSubNibble(state[0][0]);
    newState[0][1] = invSubNibble(state[0][1]);

    // Substitusi Inverse baris 1
    newState[1][0] = invSubNibble(state[1][0]);
    newState[1][1] = invSubNibble(state[1][1]);

    return newState;
}

// ─────────────────────────────────────────────
// 3. shiftRows — Pergeseran Baris State Matrix (Enkripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan pergeseran baris (ShiftRows) pada state matrix 2x2.
 * 
 * Cara kerja:
 * - Baris 0 (atas) : Tetap / tidak bergeser
 * - Baris 1 (bawah): Digeser ke kiri secara melingkar (circular shift left) sebanyak 1 posisi
 * - Pada matriks 2x2, pergeseran 1 posisi kiri pada baris berisi 2 elemen 
 *   berarti menukar elemen kiri dan kanan.
 * 
 * Hubungan State:
 *   Sebelum:                 Sesudah:
 *   │ S00   S01 │           │ S00   S01 │   ◄ Baris 0 tetap
 *   │ S10   S11 │   ───►    │ S11   S10 │   ◄ Baris 1 ditukar
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @returns {string[][]} Matrix 2x2 baru setelah ShiftRows
 */
export function shiftRows(state) {
    const newState = copyMatrix(state);

    // Baris 0 tetap
    newState[0][0] = state[0][0];
    newState[0][1] = state[0][1];

    // Baris 1 ditukar (geser kiri 1 posisi)
    newState[1][0] = state[1][1]; // S10 mendapat nilai S11
    newState[1][1] = state[1][0]; // S11 mendapat nilai S10

    return newState;
}

// ─────────────────────────────────────────────
// 4. invShiftRows — Pergeseran Baris Inverse (Dekripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan pergeseran baris inverse (InvShiftRows) pada state matrix 2x2.
 * 
 * Cara kerja:
 * - Baris 0 (atas) : Tetap
 * - Baris 1 (bawah): Geser ke kanan secara melingkar sebanyak 1 posisi.
 * - Pada matriks 2x2, geser kanan 1 posisi melingkar menghasilkan hal yang sama
 *   dengan geser kiri 1 posisi (yaitu saling menukar).
 * - Maka secara kode, `invShiftRows` identik dengan `shiftRows`.
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @returns {string[][]} Matrix 2x2 baru setelah InvShiftRows
 */
export function invShiftRows(state) {
    // Memanggil shiftRows karena logikanya sama persis untuk ukuran matriks 2x2
    return shiftRows(state);
}

// ─────────────────────────────────────────────

// 5. mixColumns — Pencampuran Kolom State Matrix (Enkripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan operasi MixColumns pada state matrix 2x2.
 * 
 * Cara kerja:
 * - Mengalikan setiap kolom state matrix dengan matriks konstan:
 *   │ 1  4 │
 *   │ 4  1 │
 * - Operasi perkalian (•) dan penjumlahan (⊕) dilakukan di GF(2⁴)
 * - Hasil per kolom c:
 *   S'0c = (1 • S0c) ⊕ (4 • S1c)
 *   S'1c = (4 • S0c) ⊕ (1 • S1c)
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @returns {string[][]} Matrix 2x2 baru hasil MixColumns
 */
export function mixColumns(state) {
    const newState = copyMatrix(state);

    for (let col = 0; col < 2; col++) {
        // Ambil elemen kolom ke-col (konversi dari biner ke integer)
        const s0 = nibbleToInt(state[0][col]);
        const s1 = nibbleToInt(state[1][col]);

        // Hitung baris 0 kolom ke-col
        // S'0c = (1 • s0) ⊕ (4 • s1)
        const s0Out = gfAdd(gfMul(1, s0), gfMul(4, s1));

        // Hitung baris 1 kolom ke-col
        // S'1c = (4 • s0) ⊕ (1 • s1)
        const s1Out = gfAdd(gfMul(4, s0), gfMul(1, s1));

        // Tulis kembali ke state matrix baru (konversi ke biner)
        newState[0][col] = intToNibble(s0Out);
        newState[1][col] = intToNibble(s1Out);
    }

    return newState;
}

// ─────────────────────────────────────────────
// 6. invMixColumns — Pencampuran Kolom Inverse (Dekripsi)
// ─────────────────────────────────────────────

/**
 * Melakukan operasi Inverse MixColumns pada state matrix 2x2.
 * 
 * Cara kerja:
 * - Mengalikan setiap kolom state matrix dengan matriks inverse konstan:
 *   │ 9  2 │
 *   │ 2  9 │
 * - Hasil per kolom c:
 *   S'0c = (9 • S0c) ⊕ (2 • S1c)
 *   S'1c = (2 • S0c) ⊕ (9 • S1c)
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @returns {string[][]} Matrix 2x2 baru hasil InvMixColumns
 */
export function invMixColumns(state) {
    const newState = copyMatrix(state);

    for (let col = 0; col < 2; col++) {
        const s0 = nibbleToInt(state[0][col]);
        const s1 = nibbleToInt(state[1][col]);

        // S'0c = (9 • s0) ⊕ (2 • s1)
        const s0Out = gfAdd(gfMul(9, s0), gfMul(2, s1));

        // S'1c = (2 • s0) ⊕ (9 • s1)
        const s1Out = gfAdd(gfMul(2, s0), gfMul(9, s1));

        newState[0][col] = intToNibble(s0Out);
        newState[1][col] = intToNibble(s1Out);
    }

    return newState;
}

// ─────────────────────────────────────────────
// 7. getMixColumnsDetails — Menghasilkan detail teks kalkulasi perkalian & XOR
// ─────────────────────────────────────────────

/**
 * Menghasilkan log penjelasan langkah-demi-langkah perhitungan MixColumns / InvMixColumns
 * untuk ditampilkan di UI.
 * 
 * @param {string[][]} state - Matrix sebelum transformasi
 * @param {boolean} isInverse - True jika InvMixColumns, False jika MixColumns biasa
 * @returns {string} Penjelasan detail perhitungan
 */
export function getMixColumnsDetails(state, isInverse = false) {
    const matrixName = isInverse ? 'InvMixColumns' : 'MixColumns';
    const m00 = isInverse ? 9 : 1;
    const m01 = isInverse ? 2 : 4;
    const m10 = isInverse ? 2 : 4;
    const m11 = isInverse ? 9 : 1;

    let log = `=== Detail Kalkulasi ${matrixName} ===\n`;

    for (let col = 0; col < 2; col++) {
        const s0Bin = state[0][col];
        const s1Bin = state[1][col];
        const s0Val = nibbleToInt(s0Bin);
        const s1Val = nibbleToInt(s1Bin);

        // Langkah perkalian per elemen
        const mul00 = gfMul(m00, s0Val);
        const mul01 = gfMul(m01, s1Val);
        const mul10 = gfMul(m10, s0Val);
        const mul11 = gfMul(m11, s1Val);

        const out0 = gfAdd(mul00, mul01);
        const out1 = gfAdd(mul10, mul11);

        log += `\n[Kolom ${col}]\n`;
        log += `Input: S0${col}=${s0Bin} (${s0Val.toString(16).toUpperCase()}), S1${col}=${s1Bin} (${s1Val.toString(16).toUpperCase()})\n`;

        log += `Baris 0:\n`;
        log += `  - Perkalian GF: (${m00} • ${s0Val.toString(16).toUpperCase()}) = ${mul00.toString(16).toUpperCase()} (${intToNibble(mul00)})\n`;
        log += `  - Perkalian GF: (${m01} • ${s1Val.toString(16).toUpperCase()}) = ${mul01.toString(16).toUpperCase()} (${intToNibble(mul01)})\n`;
        log += `  - Penjumlahan XOR: ${intToNibble(mul00)} ⊕ ${intToNibble(mul01)} = ${intToNibble(out0)} (${out0.toString(16).toUpperCase()})\n`;

        log += `Baris 1:\n`;
        log += `  - Perkalian GF: (${m10} • ${s0Val.toString(16).toUpperCase()}) = ${mul10.toString(16).toUpperCase()} (${intToNibble(mul10)})\n`;
        log += `  - Perkalian GF: (${m11} • ${s1Val.toString(16).toUpperCase()}) = ${mul11.toString(16).toUpperCase()} (${intToNibble(mul11)})\n`;
        log += `  - Penjumlahan XOR: ${intToNibble(mul10)} ⊕ ${intToNibble(mul11)} = ${intToNibble(out1)} (${out1.toString(16).toUpperCase()})\n`;
    }

    return log;
}

// ─────────────────────────────────────────────
// 8. addRoundKey — XOR State Matrix dengan Round Key
// ─────────────────────────────────────────────

/**
 * Melakukan operasi AddRoundKey pada state matrix 2x2.
 * 
 * Cara kerja:
 * - Mengonversi 16-bit round key menjadi matriks key 2x2 (column-major)
 * - Melakukan XOR bit demi bit antara elemen state matrix dengan elemen key matrix
 *   yang bersesuaian pada posisi yang sama.
 * 
 * @param {string[][]} state - Matrix 2x2 berisi nibble biner
 * @param {string} roundKey - Round key 16-bit
 * @returns {string[][]} Matrix 2x2 baru setelah AddRoundKey
 */
export function addRoundKey(state, roundKey) {
    const keyMatrix = toStateMatrix(roundKey);
    const newState = copyMatrix(state);

    for (let row = 0; row < 2; row++) {
        for (let col = 0; col < 2; col++) {
            newState[row][col] = xor(state[row][col], keyMatrix[row][col]);
        }
    }

    return newState;
}

// ─────────────────────────────────────────────
// 9. encrypt — Proses Enkripsi S-AES Lengkap (2 Round)
// ─────────────────────────────────────────────

/**
 * Melakukan enkripsi Simplified AES (S-AES) pada plaintext 16-bit.
 * 
 * Alur Proses:
 * 1. Key Expansion: Key 16-bit diekspansi menjadi K0, K1, K2.
 * 2. Round 0 (Initial AddRoundKey):
 *    State = Plaintext ⊕ K0
 * 3. Round 1:
 *    - SubNibbles
 *    - ShiftRows
 *    - MixColumns
 *    - AddRoundKey (⊕ K1)
 * 4. Round 2 (Round Terakhir, Tanpa MixColumns):
 *    - SubNibbles
 *    - ShiftRows
 *    - AddRoundKey (⊕ K2)
 * 5. Ciphertext: Konversi state matrix akhir menjadi 16-bit biner.
 * 
 * @param {string} plaintext - Biner 16-bit plaintext (contoh: "0110111101101011")
 * @param {string} key - Biner 16-bit key (contoh: "1010011700111011" -> menggunakan biner saja)
 * @returns {object} Object berisi ciphertext dan salinan state matrix setiap langkah untuk visualisasi UI
 */
export function encrypt(plaintext, key) {
    // 1. Ekspansi Kunci
    const keyData = keyExpansion(key);
    const K0 = keyData.K0;
    const K1 = keyData.K1;
    const K2 = keyData.K2;

    // Konversi key ke matrix untuk visualisasi UI
    const K0Matrix = toStateMatrix(K0);
    const K1Matrix = toStateMatrix(K1);
    const K2Matrix = toStateMatrix(K2);

    // Inisialisasi State Matrix awal dari Plaintext
    const stateInput = toStateMatrix(plaintext);

    // ===== ROUND 0 (Initial Round) =====
    const stateR0Out = addRoundKey(stateInput, K0);

    // ===== ROUND 1 =====
    const stateR1Sub = subNibbles(stateR0Out);
    const stateR1Shift = shiftRows(stateR1Sub);
    const stateR1Mix = mixColumns(stateR1Shift);
    const stateR1MixDetails = getMixColumnsDetails(stateR1Shift, false);
    const stateR1Out = addRoundKey(stateR1Mix, K1);

    // ===== ROUND 2 (Round Terakhir) =====
    const stateR2Sub = subNibbles(stateR1Out);
    const stateR2Shift = shiftRows(stateR2Sub);
    const stateR2Out = addRoundKey(stateR2Shift, K2); // Final State

    // Konversi State Matrix akhir menjadi 16-bit Ciphertext
    const ciphertext = fromStateMatrix(stateR2Out);

    // Kembalikan objek data komprehensif untuk dirender step-by-step di UI
    return {
        plaintext,
        key,
        ciphertext,
        keyExpansion: keyData,
        steps: {
            round0: {
                input: stateInput,
                key: K0Matrix,
                output: stateR0Out
            },
            round1: {
                input: stateR0Out,
                subNibbles: stateR1Sub,
                shiftRows: stateR1Shift,
                mixColumns: stateR1Mix,
                mixColumnsDetails: stateR1MixDetails,
                key: K1Matrix,
                output: stateR1Out
            },
            round2: {
                input: stateR1Out,
                subNibbles: stateR2Sub,
                shiftRows: stateR2Shift,
                key: K2Matrix,
                output: stateR2Out // Final State
            }
        }
    };
}

// ─────────────────────────────────────────────
// 10. decrypt — Proses Dekripsi S-AES Lengkap (2 Round)
// ─────────────────────────────────────────────

/**
 * Melakukan dekripsi Simplified AES (S-AES) pada ciphertext 16-bit.
 * 
 * Alur Proses (Kebalikan Enkripsi):
 * 1. Key Expansion: Key 16-bit diekspansi menjadi K0, K1, K2.
 * 2. Round 0 Decryption:
 *    State = Ciphertext ⊕ K2
 * 3. Round 1 Decryption:
 *    - InvShiftRows
 *    - InvSubNibbles
 *    - AddRoundKey (⊕ K1)
 *    - InvMixColumns (Menggunakan matriks inverse [9,2;2,9])
 * 4. Round 2 Decryption (Round Terakhir):
 *    - InvShiftRows
 *    - InvSubNibbles
 *    - AddRoundKey (⊕ K0)
 * 5. Plaintext: Konversi state matrix akhir menjadi 16-bit biner.
 * 
 * @param {string} ciphertext - Biner 16-bit ciphertext
 * @param {string} key - Biner 16-bit key
 * @returns {object} Object berisi plaintext dan salinan state matrix setiap langkah untuk visualisasi UI
 */
export function decrypt(ciphertext, key) {
    // 1. Ekspansi Kunci
    const keyData = keyExpansion(key);
    const K0 = keyData.K0;
    const K1 = keyData.K1;
    const K2 = keyData.K2;

    // Konversi key ke matrix untuk visualisasi UI
    const K0Matrix = toStateMatrix(K0);
    const K1Matrix = toStateMatrix(K1);
    const K2Matrix = toStateMatrix(K2);

    // Inisialisasi State Matrix dari Ciphertext
    const stateInput = toStateMatrix(ciphertext);

    // ===== ROUND 0 DECRYPTION =====
    const stateR0Out = addRoundKey(stateInput, K2);

    // ===== ROUND 1 DECRYPTION =====
    const stateR1Shift = invShiftRows(stateR0Out);
    const stateR1Sub = invSubNibbles(stateR1Shift);
    const stateR1Key = addRoundKey(stateR1Sub, K1);
    const stateR1Mix = invMixColumns(stateR1Key);
    const stateR1MixDetails = getMixColumnsDetails(stateR1Key, true);

    // ===== ROUND 2 DECRYPTION =====
    const stateR2Shift = invShiftRows(stateR1Mix);
    const stateR2Sub = invSubNibbles(stateR2Shift);
    const stateR2Out = addRoundKey(stateR2Sub, K0); // Final State (Plaintext asli)

    // Konversi State Matrix akhir menjadi 16-bit Plaintext
    const plaintext = fromStateMatrix(stateR2Out);

    return {
        plaintext,
        key,
        ciphertext,
        keyExpansion: keyData,
        steps: {
            round0: {
                input: stateInput,
                key: K2Matrix,
                output: stateR0Out
            },
            round1: {
                input: stateR0Out,
                shiftRows: stateR1Shift,
                subNibbles: stateR1Sub,
                addRoundKey: stateR1Key,
                key: K1Matrix,
                mixColumns: stateR1Mix,
                mixColumnsDetails: stateR1MixDetails,
                output: stateR1Mix
            },
            round2: {
                input: stateR1Mix,
                shiftRows: stateR2Shift,
                subNibbles: stateR2Sub,
                key: K0Matrix,
                output: stateR2Out // Final State (Plaintext)
            }
        }
    };
}




