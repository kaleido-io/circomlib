const chai = require("chai");
const fs = require("fs");
const path = require("path");
const wasm_tester = require("circom_tester").wasm;

const { generate } = require("../scripts/poseidon_bls12381/grain");
const { BLS12_381_R: R, ROUNDS_F, INSTANCES, circomConstants } = require("../scripts/poseidon_bls12381/gen");
// shared with the JavaScript, Go and Solidity implementations of the same hash
const vectors = require("./poseidon_bls12381_vectors.json");

const assert = chai.assert;

// The plain Poseidon permutation with the x^5 S-box, on a state of t elements
function permute(p, t, roundsF, roundsP, C, M, initial) {
    let state = initial.slice();
    for (let r = 0; r < roundsF + roundsP; r++) {
        const full = r < roundsF / 2 || r >= roundsF / 2 + roundsP;
        state = state.map((s, i) => (s + C[r * t + i]) % p);
        state = state.map((s, i) => (full || i === 0 ? s ** 5n % p : s));
        const prev = state;
        state = M.map((row) => row.reduce((acc, m, j) => (acc + m * prev[j]) % p, 0n));
    }
    return state;
}

function reference(inputs, initialState = 0n) {
    const t = inputs.length + 1;
    const { roundsP, C, M } = INSTANCES[t];
    return permute(R, t, ROUNDS_F, roundsP, C, M, [initialState, ...inputs]);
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

describe("Poseidon constants for BLS12-381", function () {
    this.timeout(100000);

    it("The constants file is the output of the generator", () => {
        const file = path.join(__dirname, "..", "circuits", "poseidon_bls12381_constants.circom");
        assert.equal(fs.readFileSync(file, "utf8"), circomConstants);
    });

    // poseidonperm_x5_255_3 of the reference implementation of the Poseidon
    // paper: width 3, 8 full and 57 partial rounds
    it("The generator reproduces the reference test vector for BLS12-381", () => {
        const { C, M } = generate(R, 3, 8, 57);
        assert.deepEqual(permute(R, 3, 8, 57, C, M, [0n, 1n, 2n]), [
            0x28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78an,
            0x51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4n,
            0x3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79an
        ]);
    });

    it("The generator reproduces the BN254 constants of circomlibjs", () => {
        const bn254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
        const roundsP = [56, 57, 56, 60, 60, 63, 64, 63];
        const file = path.join(path.dirname(require.resolve("circomlibjs")), "..", "src", "poseidon_constants.json");
        const expected = JSON.parse(fs.readFileSync(file, "utf8"));
        for (let t = 2; t <= 9; t++) {
            const { C, M } = generate(bn254, t, 8, roundsP[t - 2]);
            assert.deepEqual(C, expected.C[t - 2].map(BigInt), `round constants, t=${t}`);
            assert.deepEqual(M, expected.M[t - 2].map((row) => row.map(BigInt)), `MDS matrix, t=${t}`);
        }
    });
});

describe("Poseidon circuit test, BLS12-381", function () {
    let circuit;
    let circuitEx;

    this.timeout(1000000);

    before(async () => {
        circuit = await wasm_tester(path.join(__dirname, "circuits", "poseidon_bls12381_test.circom"), {
            prime: "bls12381"
        });
        circuitEx = await wasm_tester(path.join(__dirname, "circuits", "poseidonex_bls12381_test.circom"), {
            prime: "bls12381"
        });
    });

    it("Should match the shared test vectors", async () => {
        assert(vectors.length > 0);
        for (const v of vectors) {
            const n = v.inputs.length;
            const inputs = v.inputs.map(BigInt);
            assert.equal(reference(inputs)[0], BigInt(v.output));
            const padded = inputs.concat(new Array(5 - n).fill(0n));
            const w = await circuit.calculateWitness({ in: padded }, true);
            await circuit.checkConstraints(w);
            assert.equal(w[n], BigInt(v.output), `${n} inputs`);
        }
    });

    it("Should match the plain permutation for 1 to 5 inputs", async () => {
        for (const inputs of [
            [1n, 2n, 3n, 4n, 5n],
            [0n, 0n, 0n, 0n, 0n],
            [R - 1n, R - 1n, R - 1n, R - 1n, R - 1n],
            [3n ** 150n % R, 5n ** 140n % R, 7n ** 130n % R, 11n ** 120n % R, 13n ** 110n % R]
        ]) {
            const w = await circuit.calculateWitness({ in: inputs }, true);
            await circuit.checkConstraints(w);
            for (let n = 1; n <= 5; n++) {
                assert.equal(w[n], reference(inputs.slice(0, n))[0], `${n} inputs`);
            }
        }
    });

    it("PoseidonEx should return the permuted state", async () => {
        for (const initialState of [0n, 12345n, R - 1n]) {
            const inputs = [1n, 2n, 3n, R - 2n];
            const w = await circuitEx.calculateWitness({ inputs, initialState }, true);
            await circuitEx.checkConstraints(w);
            const expected = reference(inputs, initialState);
            for (let i = 0; i < 5; i++) {
                assert.equal(w[1 + i], expected[i], `output ${i}`);
            }
        }
    });
});

// SMTVerifierGeneric with the Poseidon hash and the 255-bit keys of BLS12-381,
// on a tree that the JavaScript, Go and Solidity implementations of the same
// tree also test: the keys 7, 8, 32 and 2^254 + 5, with the values 77, 88, 3232
// and 55
describe("SMT Verifier Generic test, BLS12-381 with Poseidon", function () {
    const root = 2971781099859936032537688189846686075608065490646255167671340852313129983783n;
    const bigKey = (1n << 254n) + 5n;
    // of the path to the leaf of bigKey, which is at depth 2
    const siblings = [
        6078233907940003030593380544987085887133951777386350432180561269130290290766n,
        31501430224685219936706133600334306223781567383635316873588849817232830676635n
    ].concat(new Array(8).fill(0n));
    const inclusion = { enabled: 1, fnc: 0, root, siblings, oldKey: 0, oldValue: 0, isOld0: 0, key: bigKey, value: 55n };
    // 9 is not in the tree: its path ends at the leaf of bigKey
    const exclusion = { enabled: 1, fnc: 1, root, siblings, oldKey: bigKey, oldValue: 55n, isOld0: 0, key: 9n, value: 0 };

    let circuit;

    this.timeout(1000000);

    async function check(inputs) {
        const w = await circuit.calculateWitness(inputs, true);
        await circuit.checkConstraints(w);
    }

    before(async () => {
        circuit = await wasm_tester(
            path.join(__dirname, "circuits", "smtverifiergeneric10_poseidon_bls12381_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("The root is the hash of the path", () => {
        const hash = (...inputs) => reference(inputs)[0];
        const leaf = hash(bigKey, 55n, 1n);
        // the key ends with the bits 1, 0: right child, then left child
        assert.equal(hash(siblings[0], hash(leaf, siblings[1])), root);
    });

    it("Check inclusion of a 255-bit key", async () => {
        await check(inclusion);
    });

    it("Check exclusion where another leaf is found", async () => {
        await check(exclusion);
    });

    it("Rejects a wrong value, a wrong root and a false exclusion", async () => {
        await assertFails(check({ ...inclusion, value: 56n }));
        await assertFails(check({ ...inclusion, root: root + 1n }));
        await assertFails(check({ ...exclusion, key: bigKey }));
        await assertFails(check({ ...exclusion, key: 8n }));
    });
});
