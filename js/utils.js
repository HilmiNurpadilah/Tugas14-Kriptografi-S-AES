/**
 * =============================================================
 * utils.js — Fungsi Utilitas untuk Simplified AES (S-AES)
 * =============================================================
 * 
 * File ini berisi fungsi-fungsi dasar yang digunakan oleh
 * seluruh modul S-AES lainnya (saes.js, keyExpansion.js, dll.)
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */


// ─────────────────────────────────────────────
// 1. XOR — Operasi XOR pada dua string biner
// ─────────────────────────────────────────────

/**
 * Melakukan operasi XOR pada dua string biner yang panjangnya sama.
 * 
 * Cara kerja:
 * - Iterasi setiap karakter (bit) pada posisi yang sama
 * - Jika kedua bit sama → hasilnya '0'
 * - Jika kedua bit berbeda → hasilnya '1'
 * 
 * @param {string} a - String biner pertama (contoh: "1101")
 * @param {string} b - String biner kedua (contoh: "1010")
 * @returns {string} Hasil XOR (contoh: "0111")
 * 
 * Contoh:
 *   xor("1101", "1010") → "0111"
 *   xor("11001100", "10101010") → "01100110"
 */
export function xor(a, b) {
    // Pastikan kedua string panjangnya sama
    if (a.length !== b.length) {
        throw new Error(`XOR error: panjang berbeda (${a.length} vs ${b.length})`);
    }

    let result = '';

    // XOR setiap bit satu per satu
    for (let i = 0; i < a.length; i++) {
        // Jika bit sama → '0', jika beda → '1'
        result += a[i] === b[i] ? '0' : '1';
    }

    return result;
}


// ─────────────────────────────────────────────
// 2. binToHex — Konversi Biner ke Heksadesimal
// ─────────────────────────────────────────────

/**
 * Mengubah string biner menjadi string heksadesimal.
 * 
 * Cara kerja:
 * - Setiap 4 bit (nibble) diubah menjadi 1 digit hex
 * - "0000" → "0", "1010" → "A", "1111" → "F"
 * - Panjang input harus kelipatan 4
 * 
 * @param {string} bin - String biner (contoh: "11010010")
 * @returns {string} String heksadesimal uppercase (contoh: "D2")
 * 
 * Contoh:
 *   binToHex("1101") → "D"
 *   binToHex("11010010") → "D2"
 *   binToHex("1101001010000101") → "D285"
 */
export function binToHex(bin) {
    // Pastikan panjang kelipatan 4
    if (bin.length % 4 !== 0) {
        throw new Error(`binToHex error: panjang ${bin.length} bukan kelipatan 4`);
    }

    let hex = '';

    // Proses setiap 4 bit
    for (let i = 0; i < bin.length; i += 4) {
        // Ambil 4 bit
        const nibble = bin.substring(i, i + 4);

        // Konversi 4 bit biner ke integer, lalu ke hex
        // parseInt(nibble, 2) → mengubah string biner ke angka desimal
        // .toString(16) → mengubah angka desimal ke string hex
        hex += parseInt(nibble, 2).toString(16).toUpperCase();
    }

    return hex;
}


// ─────────────────────────────────────────────
// 3. hexToBin — Konversi Heksadesimal ke Biner
// ─────────────────────────────────────────────

/**
 * Mengubah string heksadesimal menjadi string biner.
 * 
 * Cara kerja:
 * - Setiap 1 digit hex diubah menjadi 4 bit biner
 * - "D" → "1101", "A" → "1010", "0" → "0000"
 * 
 * @param {string} hex - String heksadesimal (contoh: "D2")
 * @returns {string} String biner (contoh: "11010010")
 * 
 * Contoh:
 *   hexToBin("D") → "1101"
 *   hexToBin("D2") → "11010010"
 *   hexToBin("D285") → "1101001010000101"
 */
export function hexToBin(hex) {
    let bin = '';

    // Proses setiap digit hex
    for (let i = 0; i < hex.length; i++) {
        // parseInt(hex[i], 16) → mengubah 1 digit hex ke angka desimal
        // .toString(2) → mengubah angka desimal ke string biner
        // padBinary → pastikan selalu 4 digit (tambah leading zeros)
        bin += padBinary(parseInt(hex[i], 16).toString(2), 4);
    }

    return bin;
}


// ─────────────────────────────────────────────
// 4. padBinary — Padding String Biner
// ─────────────────────────────────────────────

/**
 * Menambahkan leading zeros pada string biner agar mencapai panjang tertentu.
 * 
 * Cara kerja:
 * - Jika string lebih pendek dari length → tambah '0' di depan
 * - Jika string sudah cukup panjang → tidak berubah
 * 
 * @param {string} bin - String biner (contoh: "101")
 * @param {number} length - Panjang yang diinginkan (contoh: 4)
 * @returns {string} String biner yang sudah di-pad (contoh: "0101")
 * 
 * Contoh:
 *   padBinary("1", 4) → "0001"
 *   padBinary("101", 4) → "0101"
 *   padBinary("1101", 4) → "1101"  (sudah cukup, tidak berubah)
 */
export function padBinary(bin, length) {
    // padStart adalah method JavaScript bawaan:
    // menambah karakter di awal string sampai mencapai panjang tertentu
    return bin.padStart(length, '0');
}


// ─────────────────────────────────────────────
// 5. splitNibble — Pecah 16-bit menjadi 4 Nibble
// ─────────────────────────────────────────────

/**
 * Memecah string biner 16-bit menjadi array berisi 4 nibble (masing-masing 4-bit).
 * 
 * Cara kerja:
 * - Input 16-bit dipotong setiap 4 bit
 * - Menghasilkan array dengan 4 elemen
 * 
 * Urutan: [n0, n1, n2, n3]
 * - n0 = bit 0-3   (nibble pertama)
 * - n1 = bit 4-7   (nibble kedua)
 * - n2 = bit 8-11  (nibble ketiga)
 * - n3 = bit 12-15 (nibble keempat)
 * 
 * @param {string} bits16 - String biner 16-bit
 * @returns {string[]} Array berisi 4 string nibble
 * 
 * Contoh:
 *   splitNibble("1101001010000101") → ["1101", "0010", "1000", "0101"]
 */
export function splitNibble(bits16) {
    if (bits16.length !== 16) {
        throw new Error(`splitNibble error: panjang ${bits16.length}, harus 16`);
    }

    return [
        bits16.substring(0, 4),   // n0: bit 0-3
        bits16.substring(4, 8),   // n1: bit 4-7
        bits16.substring(8, 12),  // n2: bit 8-11
        bits16.substring(12, 16)  // n3: bit 12-15
    ];
}


// ─────────────────────────────────────────────
// 6. mergeNibble — Gabung 4 Nibble menjadi 16-bit
// ─────────────────────────────────────────────

/**
 * Menggabungkan array berisi 4 nibble (4-bit) menjadi satu string biner 16-bit.
 * 
 * Cara kerja:
 * - Kebalikan dari splitNibble
 * - Concatenate keempat nibble secara berurutan
 * 
 * @param {string[]} nibbles - Array berisi 4 string nibble
 * @returns {string} String biner 16-bit
 * 
 * Contoh:
 *   mergeNibble(["1101", "0010", "1000", "0101"]) → "1101001010000101"
 */
export function mergeNibble(nibbles) {
    if (nibbles.length !== 4) {
        throw new Error(`mergeNibble error: harus 4 nibble, dapat ${nibbles.length}`);
    }

    // Gabungkan semua nibble menjadi satu string
    return nibbles.join('');
}


// ─────────────────────────────────────────────
// 7. toStateMatrix — 16-bit ke State Matrix 2×2
// ─────────────────────────────────────────────

/**
 * Mengubah string biner 16-bit menjadi state matrix 2×2.
 * 
 * ⚠️ PENTING: State matrix diisi KOLOM PER KOLOM (column-major order)!
 * 
 * Urutan pengisian:
 *   16-bit: n0 n1 n2 n3
 *   
 *   Matrix:
 *          Kolom 0   Kolom 1
 *   Baris 0 │  n0   │   n2   │
 *   Baris 1 │  n1   │   n3   │
 * 
 * BUKAN baris per baris! Ini sumber bug paling umum.
 * 
 * @param {string} bits16 - String biner 16-bit
 * @returns {string[][]} Matrix 2×2 berisi nibble (4-bit string)
 * 
 * Contoh:
 *   toStateMatrix("1101001010000101")
 *   → [["1101", "1000"],    ← baris 0: n0, n2
 *      ["0010", "0101"]]    ← baris 1: n1, n3
 */
export function toStateMatrix(bits16) {
    // Pecah menjadi 4 nibble
    const [n0, n1, n2, n3] = splitNibble(bits16);

    // Susun ke matrix KOLOM PER KOLOM
    // Kolom 0: n0 (atas), n1 (bawah)
    // Kolom 1: n2 (atas), n3 (bawah)
    return [
        [n0, n2],  // Baris 0: elemen dari kolom 0 dan kolom 1
        [n1, n3]   // Baris 1: elemen dari kolom 0 dan kolom 1
    ];
}


// ─────────────────────────────────────────────
// 8. fromStateMatrix — State Matrix 2×2 ke 16-bit
// ─────────────────────────────────────────────

/**
 * Mengubah state matrix 2×2 kembali menjadi string biner 16-bit.
 * 
 * Cara kerja (kebalikan dari toStateMatrix):
 *   Matrix:
 *          Kolom 0   Kolom 1
 *   Baris 0 │  S00  │  S01  │
 *   Baris 1 │  S10  │  S11  │
 * 
 *   Dibaca KOLOM PER KOLOM: S00 S10 S01 S11
 *   Output: S00 || S10 || S01 || S11
 * 
 * @param {string[][]} matrix - Matrix 2×2 berisi nibble
 * @returns {string} String biner 16-bit
 * 
 * Contoh:
 *   fromStateMatrix([["1101", "1000"],
 *                    ["0010", "0101"]])
 *   → "1101001010000101"
 *      n0   n1   n2   n3
 *     (S00)(S10)(S01)(S11)  ← dibaca kolom per kolom
 */
export function fromStateMatrix(matrix) {
    // Baca kolom per kolom:
    // Kolom 0: matrix[0][0] (S00), matrix[1][0] (S10)
    // Kolom 1: matrix[0][1] (S01), matrix[1][1] (S11)
    return matrix[0][0] + matrix[1][0] + matrix[0][1] + matrix[1][1];
}


// ─────────────────────────────────────────────
// 9. copyMatrix — Deep Copy State Matrix
// ─────────────────────────────────────────────

/**
 * Membuat salinan (deep copy) dari state matrix 2×2.
 * 
 * Mengapa diperlukan?
 * - Di JavaScript, array adalah reference type
 * - Jika kita assign matrix ke variabel baru, keduanya menunjuk ke data yang sama
 * - Perubahan di satu akan mempengaruhi yang lain
 * - Deep copy membuat salinan yang benar-benar independen
 * 
 * @param {string[][]} matrix - Matrix 2×2
 * @returns {string[][]} Salinan baru dari matrix
 * 
 * Contoh:
 *   const original = [["1101", "1000"], ["0010", "0101"]];
 *   const copy = copyMatrix(original);
 *   copy[0][0] = "0000";        // mengubah copy
 *   console.log(original[0][0]); // tetap "1101" (tidak terpengaruh)
 */
export function copyMatrix(matrix) {
    // .map() membuat array baru
    // .slice() membuat salinan dari setiap baris (sub-array)
    return matrix.map(row => row.slice());
}


// ─────────────────────────────────────────────
// 10. nibbleToInt — Nibble biner ke Integer
// ─────────────────────────────────────────────

/**
 * Mengubah string nibble (4-bit biner) menjadi integer.
 * 
 * Digunakan untuk:
 * - Lookup S-Box (perlu index angka)
 * - Operasi GF(2⁴) (perlu nilai numerik)
 * 
 * @param {string} nibble - String biner 4-bit (contoh: "1101")
 * @returns {number} Integer (contoh: 13)
 * 
 * Contoh:
 *   nibbleToInt("0000") → 0
 *   nibbleToInt("1101") → 13
 *   nibbleToInt("1111") → 15
 */
export function nibbleToInt(nibble) {
    // parseInt dengan radix 2 = parse sebagai biner
    return parseInt(nibble, 2);
}


// ─────────────────────────────────────────────
// 11. intToNibble — Integer ke Nibble biner
// ─────────────────────────────────────────────

/**
 * Mengubah integer (0-15) menjadi string nibble (4-bit biner).
 * 
 * Digunakan untuk:
 * - Mengembalikan hasil lookup S-Box ke format biner
 * - Mengembalikan hasil operasi GF(2⁴) ke format biner
 * 
 * @param {number} num - Integer 0-15
 * @returns {string} String biner 4-bit (contoh: "1101")
 * 
 * Contoh:
 *   intToNibble(0)  → "0000"
 *   intToNibble(13) → "1101"
 *   intToNibble(15) → "1111"
 */
export function intToNibble(num) {
    // .toString(2) → konversi ke string biner
    // padBinary → pastikan selalu 4 digit
    return padBinary(num.toString(2), 4);
}
