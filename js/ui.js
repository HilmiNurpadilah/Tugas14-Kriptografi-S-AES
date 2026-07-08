/**
 * =============================================================
 * ui.js — Manipulasi DOM & Rendering Simulasi S-AES
 * =============================================================
 * 
 * File ini berfokus pada rendering data visualisasi ke HTML.
 * Berisi fungsi untuk membuat matriks 2x2, log perhitungan,
 * accordion dinamis, dan inisialisasi tabel referensi.
 * 
 * Standar acuan: Edward Schaefer — A Simplified AES Algorithm
 * =============================================================
 */

import { SBOX, INV_SBOX } from './constants.js';

// ─────────────────────────────────────────────
// 1. renderStateMatrix — Membuat representasi HTML Matriks 2x2
// ─────────────────────────────────────────────

/**
 * Menghasilkan string HTML untuk visualisasi matriks 2x2.
 * 
 * @param {string[][]} matrix - Matriks 2x2 berisi nibble biner (4-bit)
 * @param {string} label - Label penjelas di atas matriks (misal: "State")
 * @returns {string} String HTML representasi matriks
 */
export function renderStateMatrix(matrix, label = '') {
    let html = `<div class="matrix-wrapper">`;
    if (label) {
        html += `<div class="matrix-label">${label}</div>`;
    }
    
    html += `<div class="matrix-grid-2x2">`;
    // Baris 0 (kiri atas, kanan atas)
    html += `<div class="matrix-cell" title="S00 (Baris 0, Kolom 0)">${matrix[0][0]}</div>`;
    html += `<div class="matrix-cell" title="S01 (Baris 0, Kolom 1)">${matrix[0][1]}</div>`;
    // Baris 1 (kiri bawah, kanan bawah)
    html += `<div class="matrix-cell" title="S10 (Baris 1, Kolom 0)">${matrix[1][0]}</div>`;
    html += `<div class="matrix-cell" title="S11 (Baris 1, Kolom 1)">${matrix[1][1]}</div>`;
    html += `</div></div>`;
    
    return html;
}

// ─────────────────────────────────────────────
// 2. renderKeyExpansion — Menampilkan langkah ekspansi kunci
// ─────────────────────────────────────────────

/**
 * Merender rincian pembentukan K0, K1, dan K2 dari Key Expansion.
 * 
 * @param {object} keyData - Objek yang dikembalikan oleh keyExpansion()
 * @returns {string} String HTML detail langkah
 */
export function renderKeyExpansion(keyData) {
    let html = `<div class="key-exp-steps">`;
    
    // Tampilkan 6 subkey w0 - w5
    html += `<div class="subkey-grid" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 1rem; margin-bottom: 1.5rem;">`;
    const subkeys = ['w0', 'w1', 'w2', 'w3', 'w4', 'w5'];
    subkeys.forEach(wk => {
        html += `
            <div class="result-box" style="padding: 0.75rem; text-align: center;">
                <span class="result-label" style="font-size: 0.75rem;">${wk}</span>
                <span class="binary-font" style="font-size: 1rem; display: block; margin-top: 0.25rem;">${keyData[wk]}</span>
            </div>
        `;
    });
    html += `</div>`;

    // Tampilkan detail hitungan (text steps)
    html += `<h4>Langkah Perhitungan Word:</h4>`;
    keyData.steps.forEach(step => {
        html += `
            <div style="margin-bottom: 1rem;">
                <h5 style="color: var(--text-primary); font-family: var(--font-heading); margin-bottom: 0.25rem;">${step.label}</h5>
                <pre class="calculation-log" style="margin-top: 0.25rem;">${step.detail}</pre>
            </div>
        `;
    });

    html += `</div>`;
    return html;
}

// ─────────────────────────────────────────────
// 3. renderRound0 — Visualisasi Round 0
// ─────────────────────────────────────────────
export function renderRound0(data, isDecryption = false) {
    const keyLabel = isDecryption ? 'K2 (Round Key 2)' : 'K0 (Initial Key)';
    return `
        <div class="state-step">
            <div class="state-step-title">Initial AddRoundKey: State Matrix ⊕ Round Key</div>
            <div class="state-viz-row">
                ${renderStateMatrix(data.input, isDecryption ? 'Ciphertext' : 'Plaintext')}
                <div class="math-operator">⊕</div>
                ${renderStateMatrix(data.key, keyLabel)}
                <div class="math-operator">=</div>
                ${renderStateMatrix(data.output, 'Output State')}
            </div>
        </div>
    `;
}

// ─────────────────────────────────────────────
// 4. renderRound1 — Visualisasi Round 1
// ─────────────────────────────────────────────
export function renderRound1(data, isDecryption = false) {
    if (isDecryption) {
        // Alur dekripsi Round 1: InvShiftRows -> InvSubNibbles -> AddRoundKey(K1) -> InvMixColumns
        return `
            <div class="state-step">
                <div class="state-step-title">1. InvShiftRows (Pergeseran Baris Inverse - Tukar Baris 1)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.input, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.shiftRows, 'Shifted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">2. InvSubNibbles (Substitusi S-Box Inverse)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.shiftRows, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.subNibbles, 'Substituted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">3. AddRoundKey: State ⊕ K1 (Round Key 1)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.subNibbles, 'Input State')}
                    <div class="math-operator">⊕</div>
                    ${renderStateMatrix(data.key, 'K1 (Key)')}
                    <div class="math-operator">=</div>
                    ${renderStateMatrix(data.addRoundKey, 'Output State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">4. InvMixColumns (Pencampuran Kolom Inverse di GF(2⁴))</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.addRoundKey, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.mixColumns, 'Mixed State')}
                </div>
                <div class="calculation-log">${data.mixColumnsDetails}</div>
            </div>
        `;
    } else {
        // Alur enkripsi Round 1: SubNibbles -> ShiftRows -> MixColumns -> AddRoundKey(K1)
        return `
            <div class="state-step">
                <div class="state-step-title">1. SubNibbles (Substitusi S-Box tiap Nibble)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.input, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.subNibbles, 'Substituted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">2. ShiftRows (Geser Kiri Baris 1 secara melingkar)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.subNibbles, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.shiftRows, 'Shifted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">3. MixColumns (Pencampuran Kolom menggunakan matriks di GF(2⁴))</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.shiftRows, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.mixColumns, 'Mixed State')}
                </div>
                <div class="calculation-log">${data.mixColumnsDetails}</div>
            </div>

            <div class="state-step">
                <div class="state-step-title">4. AddRoundKey: State ⊕ K1 (Round Key 1)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.mixColumns, 'Input State')}
                    <div class="math-operator">⊕</div>
                    ${renderStateMatrix(data.key, 'K1 (Key)')}
                    <div class="math-operator">=</div>
                    ${renderStateMatrix(data.output, 'Output State')}
                </div>
            </div>
        `;
    }
}

// ─────────────────────────────────────────────
// 5. renderRound2 — Visualisasi Round 2 (Final)
// ─────────────────────────────────────────────
export function renderRound2(data, isDecryption = false) {
    const keyLabel = isDecryption ? 'K0 (Initial Key)' : 'K2 (Round Key 2)';
    const outLabel = isDecryption ? 'Plaintext State' : 'Ciphertext State';

    if (isDecryption) {
        // Alur dekripsi Round 2: InvShiftRows -> InvSubNibbles -> AddRoundKey(K0)
        return `
            <div class="state-step">
                <div class="state-step-title">1. InvShiftRows (Tukar Baris 1)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.input, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.shiftRows, 'Shifted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">2. InvSubNibbles (Substitusi S-Box Inverse)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.shiftRows, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.subNibbles, 'Substituted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">3. AddRoundKey: State ⊕ K0 (Kunci Awal)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.subNibbles, 'Input State')}
                    <div class="math-operator">⊕</div>
                    ${renderStateMatrix(data.key, keyLabel)}
                    <div class="math-operator">=</div>
                    ${renderStateMatrix(data.output, outLabel)}
                </div>
            </div>
        `;
    } else {
        // Alur enkripsi Round 2: SubNibbles -> ShiftRows -> AddRoundKey(K2)
        return `
            <div class="state-step">
                <div class="state-step-title">1. SubNibbles (Substitusi S-Box tiap Nibble)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.input, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.subNibbles, 'Substituted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">2. ShiftRows (Tukar Baris 1)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.subNibbles, 'Input State')}
                    <div class="math-operator">➔</div>
                    ${renderStateMatrix(data.shiftRows, 'Shifted State')}
                </div>
            </div>

            <div class="state-step">
                <div class="state-step-title">3. AddRoundKey: State ⊕ K2 (Round Key 2)</div>
                <div class="state-viz-row">
                    ${renderStateMatrix(data.shiftRows, 'Input State')}
                    <div class="math-operator">⊕</div>
                    ${renderStateMatrix(data.key, keyLabel)}
                    <div class="math-operator">=</div>
                    ${renderStateMatrix(data.output, outLabel)}
                </div>
            </div>
        `;
    }
}

// ─────────────────────────────────────────────
// 6. renderSBoxTable — Menampilkan S-Box & Inv S-Box ke HTML
// ─────────────────────────────────────────────

/**
 * Merender tabel referensi S-Box atau Inverse S-Box ke elemen table.
 * 
 * @param {HTMLTableElement} tableEl - Elemen tabel target
 * @param {boolean} isInverse - Menggunakan Inverse S-Box jika true
 */
export function renderSBoxTable(tableEl, isInverse = false) {
    const sboxData = isInverse ? INV_SBOX : SBOX;
    let html = '';

    // Header Kolom (2 bit bawah)
    html += `<thead><tr><th>B \\ K</th><th>00 (0)</th><th>01 (1)</th><th>10 (2)</th><th>11 (3)</th></tr></thead>`;
    html += `<tbody>`;

    for (let r = 0; r < 4; r++) {
        // Label baris (2 bit atas)
        const rowLabel = r.toString(2).padStart(2, '0') + ` (${r})`;
        html += `<tr><td class="header-cell">${rowLabel}</td>`;
        for (let c = 0; c < 4; c++) {
            const val = sboxData[r][c];
            // Format heksadesimal uppercase
            const valHex = val.toString(16).toUpperCase();
            const valBin = val.toString(2).padStart(4, '0');
            html += `<td title="Nilai: ${valBin}">${valHex}</td>`;
        }
        html += `</tr>`;
    }
    html += `</tbody>`;

    tableEl.innerHTML = html;
}

// ─────────────────────────────────────────────
// 7. initAccordionEvents — Logika buka-tutup panel accordion
// ─────────────────────────────────────────────
export function initAccordionEvents() {
    const headers = document.querySelectorAll('.accordion-header');
    headers.forEach(header => {
        header.addEventListener('click', () => {
            const item = header.parentElement;
            // Tutup item lain jika diinginkan, atau biarkan independen
            // Di sini kita biarkan independen (bisa buka beberapa sekaligus)
            item.classList.toggle('active');
        });
    });
}

// ─────────────────────────────────────────────
// 8. initTabEvents — Logika perpindahan Tab Referensi
// ─────────────────────────────────────────────
export function initTabEvents() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            // Hilangkan status aktif dari tombol & panel lama
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));

            // Set aktif tombol baru
            btn.classList.add('active');

            // Set aktif panel yang bersesuaian
            const targetId = btn.getAttribute('data-tab');
            const targetPane = document.getElementById(targetId);
            if (targetPane) {
                targetPane.classList.add('active');
            }
        });
    });
}
