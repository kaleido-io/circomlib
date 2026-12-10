const chai = require("chai");
const path = require("path");
const wasm_tester = require("circom_tester").wasm;

const assert = chai.assert;

const r = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

function getBits(v, n) {
    const res = [];
    for (let i = 0; i < n; i++) res.push((v >> BigInt(i)) & 1n);
    return res;
}

async function assertFails(promise) {
    let failed = false;
    try {
        await promise;
    } catch (err) {
        failed = true;
    }
    assert(failed, "the witness should not have been accepted");
}

describe("Aliascheck BLS12-381 test", function () {
    this.timeout(100000);

    let cir;
    before(async () => {
        cir = await wasm_tester(
            path.join(__dirname, "circuits", "aliascheck_bls12381_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("Accepts the integers below r", async () => {
        const values = [0n, 3n, (1n << 254n) - 1n, 1n << 254n, (1n << 254n) + 1n, r - 2n, r - 1n];
        for (const v of values) {
            const w = await cir.calculateWitness({ in: getBits(v, 255) }, true);
            await cir.checkConstraints(w);
        }
    });

    it("Rejects r and the integers above it", async () => {
        const values = [r, r + 1n, r + 3n, (1n << 255n) - 1n];
        for (const v of values) {
            await assertFails(cir.calculateWitness({ in: getBits(v, 255) }, true));
        }
    });
});

describe("Num2Bits_strict BLS12-381 test", function () {
    this.timeout(100000);

    let cir;
    before(async () => {
        cir = await wasm_tester(
            path.join(__dirname, "circuits", "num2bits_strict_bls12381_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("Decomposes field elements in 255 bits", async () => {
        const values = [0n, 1n, 21888242871839275222246405745257275088548364400416034343698204186575808495617n, 1n << 254n, r - 1n];
        for (const v of values) {
            const w = await cir.calculateWitness({ in: v }, true);
            await cir.checkConstraints(w);
            await cir.assertOut(w, { out: getBits(v, 255) });
        }
    });
});

describe("SMTKeyBits BLS12-381 test", function () {
    this.timeout(100000);

    let cir;
    let strict;
    before(async () => {
        cir = await wasm_tester(
            path.join(__dirname, "circuits", "smtkeybits_bls12381_test.circom"),
            { prime: "bls12381" }
        );
        strict = await wasm_tester(
            path.join(__dirname, "circuits", "num2bits_strict_bls12381_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("Decomposes keys as Num2Bits_strict_bls12381 does", async () => {
        const values = [0n, 1n, 1n << 254n, (1n << 254n) + 5n, r - 1n];
        for (const v of values) {
            const w = await cir.calculateWitness({ in: v }, true);
            await cir.checkConstraints(w);
            await cir.assertOut(w, { out: getBits(v, 255) });
            const w2 = await strict.calculateWitness({ in: v }, true);
            await strict.assertOut(w2, { out: getBits(v, 255) });
        }
    });
});
