/**
 * =============================================================
 * test.js — Pengujian Otomatis (Testing) Algoritma S-AES
 * =============================================================
 * 
 * Pengujian ini memverifikasi kebenaran algoritma S-AES dengan
 * 5 Test Case yang bervariasi.
 * 
 * Kriteria Kelulusan Test Case:
 * 1. Ciphertext hasil enkripsi harus sesuai dengan Expected Ciphertext (KAT).
 * 2. Hasil dekripsi dari ciphertext harus kembali sama dengan plaintext asal.
 * 
 * Cara menjalankan:
 *   node test.js
 * =============================================================
 */

import { encrypt, decrypt } from './js/saes.js';

// ─────────────────────────────────────────────
// DAFTAR TEST CASES (Minimal 5)
// ─────────────────────────────────────────────
const testCases = [
    {
        id: 1,
        name: "Test Case 1: Paper Edward Schaefer (KAT Resmi)",
        plaintext: "0110111101101011", // Hex: 6F6B
        key:       "1010011100111011", // Hex: A73B
        expected:  "0000011100111000"  // Hex: 0738
    },
    {
        id: 2,
        name: "Test Case 2: All Zero Block & All Zero Key",
        plaintext: "0000000000000000", // Hex: 0000
        key:       "0000000000000000", // Hex: 0000
        expected:  "0000011100011110"  // Hex: 071E
    },
    {
        id: 3,
        name: "Test Case 3: All One Block & All One Key",
        plaintext: "1111111111111111", // Hex: FFFF
        key:       "1111111111111111", // Hex: FFFF
        expected:  "0101001101000011"  // Hex: 5343
    },
    {
        id: 4,
        name: "Test Case 4: Alternating Pattern 1010",
        plaintext: "1010101010101010", // Hex: AAAA
        key:       "0101010101010101", // Hex: 5555
        expected:  "0110010001101011"  // Hex: 646B
    },
    {
        id: 5,
        name: "Test Case 5: Custom Random Bit Pattern",
        plaintext: "1101011100101000", // Hex: D728
        key:       "0100101011110101", // Hex: 4AF5
        expected:  "0010010011101100"  // Hex: 24EC
    }
];

// ─────────────────────────────────────────────
// RUNNER PENGUJIAN
// ─────────────────────────────────────────────
console.log("=============================================================");
console.log("   MEMULAI UJI COBA OTOMATIS SIMPLIFIED AES (S-AES)");
console.log("=============================================================\n");

let passedCount = 0;

testCases.forEach((tc) => {
    console.log(`[Running] ${tc.name}`);
    console.log(`  - Plaintext : ${formatBinary(tc.plaintext)}`);
    console.log(`  - Key       : ${formatBinary(tc.key)}`);

    // 1. Uji Enkripsi
    const encResult = encrypt(tc.plaintext, tc.key);
    const actualCipher = encResult.ciphertext;

    // 2. Uji Dekripsi
    const decResult = decrypt(actualCipher, tc.key);
    const decryptedPlain = decResult.plaintext;

    // 3. Verifikasi Kebenaran
    const isEncryptionValid = actualCipher === tc.expected;
    const isDecryptionValid = decryptedPlain === tc.plaintext;
    const isPassed = isEncryptionValid && isDecryptionValid;

    if (isPassed) {
        passedCount++;
        console.log(`  - Status    : \x1b[32mPASSED\x1b[0m`);
    } else {
        console.log(`  - Status    : \x1b[31mFAILED\x1b[0m`);
        if (!isEncryptionValid) {
            console.log(`    ⚠️ ERROR Enkripsi:`);
            console.log(`       Hasil Aktual: ${formatBinary(actualCipher)}`);
            console.log(`       Hasil Target: ${formatBinary(tc.expected)}`);
        }
        if (!isDecryptionValid) {
            console.log(`    ⚠️ ERROR Dekripsi:`);
            console.log(`       Hasil Kembali: ${formatBinary(decryptedPlain)}`);
            console.log(`       Hasil Asal   : ${formatBinary(tc.plaintext)}`);
        }
    }
    console.log("-------------------------------------------------------------");
});

console.log(`\nHasil Akhir: ${passedCount} dari ${testCases.length} Test Cases LULUS.`);
console.log("=============================================================");

// Helper spacing biner
function formatBinary(bin) {
    let formatted = '';
    for (let i = 0; i < bin.length; i++) {
        if (i > 0 && i % 4 === 0) formatted += ' ';
        formatted += bin[i];
    }
    return formatted;
}
