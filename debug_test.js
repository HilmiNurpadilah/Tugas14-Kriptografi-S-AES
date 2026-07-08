import { encrypt } from './js/saes.js';

const p = "0110111101101011"; // 6F6B
const k = "1010011100111011"; // A73B

const res = encrypt(p, k);

console.log("=== DETAIL LANGKAH ENKRIPSI TEST CASE 1 (6F6B & A73B) ===");
console.log("Plaintext Hex :", p.match(/.{4}/g).map(b => parseInt(b, 2).toString(16).toUpperCase()).join(''));
console.log("Key Hex       :", k.match(/.{4}/g).map(b => parseInt(b, 2).toString(16).toUpperCase()).join(''));
console.log("Ciphertext Hex:", res.ciphertext.match(/.{4}/g).map(b => parseInt(b, 2).toString(16).toUpperCase()).join(''));

console.log("\n--- ROUND KEYS ---");
console.log("K0 Hex:", res.keyExpansion.K0.match(/.{4}/g).map(b => parseInt(b, 2).toString(16).toUpperCase()).join(''));
console.log("K1 Hex:", res.keyExpansion.K1.match(/.{4}/g).map(b => parseInt(b, 2).toString(16).toUpperCase()).join(''));
console.log("K2 Hex:", res.keyExpansion.K2.match(/.{4}/g).map(b => parseInt(b, 2).toString(16).toUpperCase()).join(''));

console.log("\n--- ROUND 0 ---");
printMatrix("Input State", res.steps.round0.input);
printMatrix("Key K0", res.steps.round0.key);
printMatrix("Output Round 0", res.steps.round0.output);

console.log("\n--- ROUND 1 ---");
printMatrix("Input Round 1", res.steps.round1.input);
printMatrix("After SubNibbles", res.steps.round1.subNibbles);
printMatrix("After ShiftRows", res.steps.round1.shiftRows);
printMatrix("After MixColumns", res.steps.round1.mixColumns);
printMatrix("Key K1", res.steps.round1.key);
printMatrix("Output Round 1", res.steps.round1.output);

console.log("\n--- ROUND 2 ---");
printMatrix("Input Round 2", res.steps.round2.input);
printMatrix("After SubNibbles", res.steps.round2.subNibbles);
printMatrix("After ShiftRows", res.steps.round2.shiftRows);
printMatrix("Key K2", res.steps.round2.key);
printMatrix("Output Round 2 (Final)", res.steps.round2.output);

function printMatrix(label, matrix) {
    const hexMatrix = matrix.map(row => row.map(cell => parseInt(cell, 2).toString(16).toUpperCase()));
    console.log(`${label}:`);
    console.log(`  | ${hexMatrix[0][0]}  ${hexMatrix[0][1]} |`);
    console.log(`  | ${hexMatrix[1][0]}  ${hexMatrix[1][1]} |`);
}
