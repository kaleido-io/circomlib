const chai = require("chai");
const path = require("path");
const wasm_tester = require("circom_tester").wasm;

const newMemEmptyTrie = require("circomlibjs").newMemEmptyTrie;

const assert = chai.assert;

const N_LEVELS = 10;

async function assertFails(promise) {
    let failed = false;
    try {
        await promise;
    } catch (err) {
        failed = true;
    }
    assert(failed, "the witness should not have been accepted");
}

// The generic verifier with the Poseidon hash and the strict bit decomposition
// of BN254 must accept what SMTVerifier accepts
describe("SMT Verifier Generic test, BN254 with Poseidon", function () {
    let circuit;
    let reference;
    let tree;

    this.timeout(100000);

    async function inputsFor(_key) {
        const key = tree.F.e(_key);
        const res = await tree.find(key);
        const siblings = res.siblings.map((s) => tree.F.toObject(s));
        while (siblings.length < N_LEVELS) siblings.push(0);
        if (res.found) {
            return {
                enabled: 1,
                fnc: 0,
                root: tree.F.toObject(tree.root),
                siblings: siblings,
                oldKey: 0,
                oldValue: 0,
                isOld0: 0,
                key: tree.F.toObject(key),
                value: tree.F.toObject(res.foundValue)
            };
        }
        return {
            enabled: 1,
            fnc: 1,
            root: tree.F.toObject(tree.root),
            siblings: siblings,
            oldKey: res.isOld0 ? 0 : tree.F.toObject(res.notFoundKey),
            oldValue: res.isOld0 ? 0 : tree.F.toObject(res.notFoundValue),
            isOld0: res.isOld0 ? 1 : 0,
            key: tree.F.toObject(key),
            value: 0
        };
    }

    async function check(inputs) {
        const w = await circuit.calculateWitness(inputs, true);
        await circuit.checkConstraints(w);
        const wRef = await reference.calculateWitness(inputs, true);
        await reference.checkConstraints(wRef);
    }

    before(async () => {
        circuit = await wasm_tester(path.join(__dirname, "circuits", "smtverifiergeneric10_test.circom"));
        reference = await wasm_tester(path.join(__dirname, "circuits", "smtverifier10_test.circom"));

        tree = await newMemEmptyTrie();
        await tree.insert(7, 77);
        await tree.insert(8, 88);
        await tree.insert(32, 3232);
    });

    it("Check inclusion in a tree of 3", async () => {
        for (const key of [7, 8, 32]) {
            await check(await inputsFor(key));
        }
    });

    it("Check exclusion in a tree of 3", async () => {
        for (const key of [0, 6, 9, 33, 31, 16, 64]) {
            await check(await inputsFor(key));
        }
    });

    it("Check not enabled accepts anything", async () => {
        const siblings = [];
        for (let i = 0; i < N_LEVELS; i++) siblings.push(i);
        await check({ enabled: 0, fnc: 0, root: 1, siblings, oldKey: 22, oldValue: 33, isOld0: 0, key: 44, value: 0 });
    });

    it("Rejects what SMTVerifier rejects", async () => {
        const wrongValue = await inputsFor(7);
        wrongValue.value = 78;
        await assertFails(circuit.calculateWitness(wrongValue, true));
        await assertFails(reference.calculateWitness(wrongValue, true));

        const wrongRoot = await inputsFor(8);
        wrongRoot.root = wrongRoot.root + 1n;
        await assertFails(circuit.calculateWitness(wrongRoot, true));

        // exclusion claimed for a key that is in the tree
        const present = await inputsFor(32);
        const excluded = Object.assign({}, present, { fnc: 1, oldKey: present.key, oldValue: present.value, value: 0 });
        await assertFails(circuit.calculateWitness(excluded, true));
        await assertFails(reference.calculateWitness(excluded, true));
    });
});

// The same verifier in a circuit compiled for the scalar field of BLS12-381,
// with the 255-bit decomposition of the key
describe("SMT Verifier Generic test, BLS12-381", function () {
    const r = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
    const mod = (a) => ((a % r) + r) % r;
    // the stand-ins of test/circuits/smtverifiergeneric10_bls12381_test.circom
    const hash1 = (key, value) => mod(mod(key + 2n * value + 1n) ** 5n + key);
    const hash2 = (L, R) => mod(mod(L + 3n * R + 7n) ** 5n + R);
    const bit = (key, i) => (key >> BigInt(i)) & 1n;

    // root and siblings of the path to the leaf "target", in a tree holding
    // that leaf and at most one other
    function treePath(target, other) {
        const siblings = new Array(N_LEVELS).fill(0n);
        let node = hash1(target.key, target.value);
        let depth = 0;
        if (other) {
            while (bit(target.key, depth) === bit(other.key, depth)) depth++;
            siblings[depth] = hash1(other.key, other.value);
            depth++;
        }
        for (let level = depth - 1; level >= 0; level--) {
            node = bit(target.key, level) ? hash2(siblings[level], node) : hash2(node, siblings[level]);
        }
        return { root: node, siblings };
    }

    // a key that takes 255 bits, which is not an element of the BN254 field
    const big = { key: (1n << 254n) + 5n, value: 55n };
    const four = { key: 4n, value: 44n };
    const six = { key: 6n, value: 66n };

    let circuit;

    this.timeout(100000);

    async function check(inputs) {
        const w = await circuit.calculateWitness(inputs, true);
        await circuit.checkConstraints(w);
    }

    before(async () => {
        circuit = await wasm_tester(
            path.join(__dirname, "circuits", "smtverifiergeneric10_bls12381_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("Check inclusion in a tree of 1", async () => {
        const { root, siblings } = treePath(big);
        await check({ enabled: 1, fnc: 0, root, siblings, oldKey: 0, oldValue: 0, isOld0: 0, key: big.key, value: big.value });
    });

    it("Check inclusion in a tree of 2", async () => {
        // the keys part at the first level
        let p = treePath(big, four);
        await check({ enabled: 1, fnc: 0, root: p.root, siblings: p.siblings, oldKey: 0, oldValue: 0, isOld0: 0, key: big.key, value: big.value });
        const rootOfBigAndFour = p.root;
        p = treePath(four, big);
        assert.equal(p.root, rootOfBigAndFour);
        await check({ enabled: 1, fnc: 0, root: p.root, siblings: p.siblings, oldKey: 0, oldValue: 0, isOld0: 0, key: four.key, value: four.value });

        // the keys part at the second level
        p = treePath(six, four);
        assert.equal(p.root, treePath(four, six).root);
        await check({ enabled: 1, fnc: 0, root: p.root, siblings: p.siblings, oldKey: 0, oldValue: 0, isOld0: 0, key: six.key, value: six.value });
    });

    it("Check exclusion where another leaf is found", async () => {
        // 6 leads to the leaf of 4 in the tree of big and 4
        const p = treePath(four, big);
        await check({ enabled: 1, fnc: 1, root: p.root, siblings: p.siblings, oldKey: four.key, oldValue: four.value, isOld0: 0, key: six.key, value: 0 });
    });

    it("Check exclusion where an empty node is found", async () => {
        // 1 leads to the empty right child of the root in the tree of 4 and 6
        const root = treePath(four, six).root;
        const subtree = hash2(hash1(four.key, four.value), hash1(six.key, six.value));
        assert.equal(root, hash2(subtree, 0n));
        const siblings = new Array(N_LEVELS).fill(0n);
        siblings[0] = subtree;
        await check({ enabled: 1, fnc: 1, root, siblings, oldKey: 0, oldValue: 0, isOld0: 1, key: 1n, value: 0 });
    });

    it("Rejects a wrong value, a wrong root and a false exclusion", async () => {
        const p = treePath(big, four);
        const inclusion = { enabled: 1, fnc: 0, root: p.root, siblings: p.siblings, oldKey: 0, oldValue: 0, isOld0: 0, key: big.key, value: big.value };
        await assertFails(circuit.calculateWitness(Object.assign({}, inclusion, { value: 56n }), true));
        await assertFails(circuit.calculateWitness(Object.assign({}, inclusion, { root: p.root + 1n }), true));
        await assertFails(circuit.calculateWitness(Object.assign({}, inclusion, { fnc: 1, oldKey: big.key, oldValue: big.value, value: 0 }), true));
    });
});
