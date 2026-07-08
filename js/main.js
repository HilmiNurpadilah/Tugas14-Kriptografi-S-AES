/**
 * =============================================================
 * main.js — Entry Point & Controller Utama Simulasi S-AES
 * =============================================================
 * 
 * Modul ini berfungsi sebagai pengendali utama yang mengikat
 * logika algoritma (saes.js), utilitas (utils.js), dan UI (ui.js).
 * 
 * Modul ini di-load oleh index.html sebagai ES6 Module.
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */

import { encrypt, decrypt } from './saes.js';
import { binToHex } from './utils.js';
import {
    renderRound0,
    renderRound1,
    renderRound2,
    renderKeyExpansion,
    renderSBoxTable,
    initAccordionEvents,
    initTabEvents
} from './ui.js';

// ─────────────────────────────────────────────
// DOM Elements Selection
// ─────────────────────────────────────────────
const form = document.getElementById('saes-form');
const inputData = document.getElementById('input-data');
const inputKey = document.getElementById('input-key');
const labelInputData = document.getElementById('label-input-data');
const btnReset = document.getElementById('btn-reset');

const resultCard = document.getElementById('result-card');
const outputBinary = document.getElementById('output-binary');
const outputHex = document.getElementById('output-hex');

const stepsCard = document.getElementById('steps-card');
const detailKeyExpansion = document.getElementById('detail-key-expansion');
const detailRound0 = document.getElementById('detail-round-0');
const detailRound1 = document.getElementById('detail-round-1');
const detailRound2 = document.getElementById('detail-round-2');

const tableSBox = document.getElementById('table-sbox');
const tableInvSBox = document.getElementById('table-inv-sbox');

// ─────────────────────────────────────────────
// Inisialisasi Halaman
// ─────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    // 1. Render Tabel Referensi S-Box
    if (tableSBox) renderSBoxTable(tableSBox, false);
    if (tableInvSBox) renderSBoxTable(tableInvSBox, true);

    // 2. Pasang Event Accordion & Tabs
    initAccordionEvents();
    initTabEvents();

    // 3. Pasang Event Radio Button untuk mengubah label input
    const modeRadios = document.querySelectorAll('input[name="operation-mode"]');
    modeRadios.forEach(radio => {
        radio.addEventListener('change', (e) => {
            const mode = e.target.value;
            if (mode === 'encrypt') {
                labelInputData.textContent = 'Plaintext (16-bit biner)';
                inputData.placeholder = 'Contoh: 0110111101101011';
            } else {
                labelInputData.textContent = 'Ciphertext (16-bit biner)';
                inputData.placeholder = 'Contoh: 0000011700111000 (biner)';
            }
            // Bersihkan hasil jika mode diganti
            clearOutput();
        });
    });

    // 4. Formatting input biner otomatis saat diketik (opsional, mempermudah pengguna)
    [inputData, inputKey].forEach(inputEl => {
        inputEl.addEventListener('input', (e) => {
            // Hanya izinkan 0, 1, dan spasi
            let value = e.target.value.replace(/[^01]/g, '');
            
            // Format auto-spacing per 4 digit biner
            let formatted = '';
            for (let i = 0; i < value.length; i++) {
                if (i > 0 && i % 4 === 0) {
                    formatted += ' ';
                }
                formatted += value[i];
            }
            e.target.value = formatted;
            
            // Bersihkan error realtime jika sudah mengetik
            const errorId = `${e.target.id}-error`;
            const errorEl = document.getElementById(errorId);
            if (errorEl) {
                errorEl.textContent = '';
                errorEl.style.display = 'none';
            }
        });
    });
});

// ─────────────────────────────────────────────
// Aksi Form Submit (Eksekusi Kriptografi)
// ─────────────────────────────────────────────
form.addEventListener('submit', (e) => {
    e.preventDefault(); // Mencegah reload halaman

    // 1. Ambil nilai input
    const rawData = inputData.value;
    const rawKey = inputKey.value;

    // 2. Validasi input
    const cleanedData = validateAndCleanInput(rawData, 'input-data');
    const cleanedKey = validateAndCleanInput(rawKey, 'input-key');

    // Jika salah satu validasi gagal (mengembalikan null)
    if (cleanedData === null || cleanedKey === null) {
        return;
    }

    // 3. Dapatkan mode operasi (encrypt / decrypt)
    const mode = document.querySelector('input[name="operation-mode"]:checked').value;

    try {
        let result;
        if (mode === 'encrypt') {
            result = encrypt(cleanedData, cleanedKey);
        } else {
            result = decrypt(cleanedData, cleanedKey);
        }

        // 4. Render Output Hasil Akhir
        displayResults(result.ciphertext, result.plaintext, mode);

        // 5. Render Detail Langkah Simulasi ke Accordion
        renderSimulationSteps(result, mode === 'decrypt');

    } catch (error) {
        console.error("Simulation error:", error);
        alert(`Terjadi kesalahan sistem: ${error.message}. Pastikan implementasi algoritma benar.`);
    }
});

// ─────────────────────────────────────────────
// Aksi Tombol Reset
// ─────────────────────────────────────────────
btnReset.addEventListener('click', () => {
    form.reset();
    clearOutput();
    // Kembalikan label ke default
    labelInputData.textContent = 'Plaintext (16-bit biner)';
    inputData.placeholder = 'Contoh: 0110111101101011';
});

// ─────────────────────────────────────────────
// FUNGSI PENDUKUNG (HELPERS)
// ─────────────────────────────────────────────

/**
 * Memvalidasi input biner dan mengembalikan versi bersih (tanpa spasi).
 * 
 * Validasi meliputi:
 * - Keberadaan input (tidak kosong)
 * - Hanya berisi karakter '0' dan '1'
 * - Panjang bersih harus tepat 16 bit
 * 
 * @param {string} rawInput - Nilai input mentah dari DOM (mungkin berisi spasi)
 * @param {string} inputId - ID dari elemen input (untuk error mapping)
 * @returns {string|null} String biner bersih jika valid, null jika invalid
 */
function validateAndCleanInput(rawInput, inputId) {
    const errorEl = document.getElementById(`${inputId}-error`);
    
    // 1. Bersihkan semua spasi
    const cleaned = rawInput.replace(/\s+/g, '');
    
    // 2. Cek jika kosong
    if (!cleaned) {
        showInputError(errorEl, 'Input tidak boleh kosong.');
        return null;
    }

    // 3. Cek karakter biner (hanya boleh 0 dan 1)
    if (!/^[01]+$/.test(cleaned)) {
        showInputError(errorEl, 'Input hanya boleh berisi angka biner (0 atau 1).');
        return null;
    }

    // 4. Cek panjang biner (harus tepat 16 bit)
    if (cleaned.length !== 16) {
        showInputError(errorEl, `Panjang input harus tepat 16 bit. (Sekarang: ${cleaned.length} bit)`);
        return null;
    }

    // Jika valid, sembunyikan error
    if (errorEl) {
        errorEl.textContent = '';
        errorEl.style.display = 'none';
    }
    return cleaned;
}

function showInputError(errorEl, message) {
    if (errorEl) {
        errorEl.textContent = message;
        errorEl.style.display = 'block';
    }
}

function displayResults(ciphertext, plaintext, mode) {
    const finalBin = mode === 'encrypt' ? ciphertext : plaintext;
    
    // Format binary output: tambahkan spasi per 4 bit agar mudah dibaca
    let formattedBin = '';
    for (let i = 0; i < finalBin.length; i++) {
        if (i > 0 && i % 4 === 0) formattedBin += ' ';
        formattedBin += finalBin[i];
    }

    outputBinary.textContent = formattedBin;
    outputHex.textContent = binToHex(finalBin);

    // Tampilkan panel hasil
    resultCard.classList.remove('hidden');
}

function renderSimulationSteps(result, isDecryption) {
    // Render detail Key Expansion
    detailKeyExpansion.innerHTML = renderKeyExpansion(result.keyExpansion);

    // Render detail Round 0
    detailRound0.innerHTML = renderRound0(result.steps.round0, isDecryption);

    // Render detail Round 1
    detailRound1.innerHTML = renderRound1(result.steps.round1, isDecryption);

    // Render detail Round 2 (Final)
    detailRound2.innerHTML = renderRound2(result.steps.round2, isDecryption);

    // Buka otomatis accordion pertama (Key Expansion) secara default
    const firstAccItem = document.getElementById('acc-key-expansion');
    if (firstAccItem) {
        firstAccItem.classList.add('active');
    }

    // Tampilkan panel simulasi langkah-demi-langkah
    stepsCard.classList.remove('hidden');
}

function clearOutput() {
    resultCard.classList.add('hidden');
    stepsCard.classList.add('hidden');
    
    detailKeyExpansion.innerHTML = '';
    detailRound0.innerHTML = '';
    detailRound1.innerHTML = '';
    detailRound2.innerHTML = '';

    // Bersihkan semua accordion active state
    document.querySelectorAll('.accordion-item').forEach(item => {
        item.classList.remove('active');
    });

    // Bersihkan semua error
    document.querySelectorAll('.error-message').forEach(err => {
        err.textContent = '';
        err.style.display = 'none';
    });
}
