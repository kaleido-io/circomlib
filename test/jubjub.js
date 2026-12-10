const chai = require("chai");
const fs = require("fs");
const path = require("path");
const wasm_tester = require("circom_tester").wasm;

const assert = chai.assert;

// Jubjub: -x^2 + y^2 = 1 + d x^2 y^2 over the scalar field of BLS12-381
const r = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
// d = -(10240/10241)
const d = 19257038036680949359750312669786877991949435402254120286184196891950884077233n;
// order of the prime subgroup; the curve has 8 * ORDER points
const ORDER = 6554484396890773809930967563523245729705921265872317281365359162392183254199n;
// generator of the prime subgroup
const BASE = [
    8076246640662884909881801758704306714034609987455869804520522091855516602923n,
    13262374693698910701929044844600465831413122818447359594527400194675274060458n
];
const IDENTITY = [0n, 1n];

const mod = (v) => ((v % r) + r) % r;

function inv(a) {
    let [r0, r1, s0, s1] = [mod(a), r, 1n, 0n];
    while (r1 !== 0n) {
        const q = r0 / r1;
        [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
    }
    return mod(s0);
}

const isOnCurve = ([x, y]) => mod(-x * x + y * y) === mod(1n + d * x * x * y * y);

function add([x1, y1], [x2, y2]) {
    const t = mod(d * x1 * x2 * y1 * y2);
    return [
        mod((x1 * y2 + y1 * x2) * inv(1n + t)),
        mod((y1 * y2 + x1 * x2) * inv(1n - t))
    ];
}

function mul(point, scalar) {
    let acc = IDENTITY;
    let p = point;
    for (let k = scalar; k > 0n; k >>= 1n) {
        if (k & 1n) acc = add(acc, p);
        p = add(p, p);
    }
    return acc;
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

describe("Jubjub constants test", function () {
    it("The curve parameters are those of Jubjub", () => {
        assert.equal(mod(d * 10241n), mod(-10240n));
        assert(isOnCurve(BASE));
        assert.deepEqual(mul(BASE, ORDER), IDENTITY);
        assert.notDeepEqual(mul(BASE, 1n), IDENTITY);
    });

    it("JUBJUB_BASE_POWERS()[i] is 2^i * BASE", () => {
        const src = fs.readFileSync(path.join(__dirname, "..", "circuits", "jubjub_constants.circom"), "utf8");
        const table = [...src.matchAll(/\[(\d+), (\d+)\]/g)].map((m) => [BigInt(m[1]), BigInt(m[2])]);
        // one entry for each bit of the subgroup order
        assert.equal(table.length, ORDER.toString(2).length);
        assert.equal(table.length, 252);
        let p = BASE;
        for (let i = 0; i < table.length; i++) {
            assert.deepEqual(table[i], p, "entry " + i);
            p = add(p, p);
        }
    });
});

describe("JubjubAddConst test", function () {
    this.timeout(100000);

    let circuit;
    const twoBase = add(BASE, BASE);

    before(async () => {
        circuit = await wasm_tester(
            path.join(__dirname, "circuits", "jubjubaddconst_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("Adds the constant point to points of the curve", async () => {
        const points = [IDENTITY, BASE, twoBase, mul(BASE, 12345n), mul(BASE, ORDER - 2n), mul(BASE, ORDER - 1n)];
        for (const p of points) {
            const w = await circuit.calculateWitness({ x: p[0], y: p[1] }, true);
            await circuit.checkConstraints(w);
            const expected = add(p, twoBase);
            await circuit.assertOut(w, { xout: expected[0], yout: expected[1] });
        }
    });

    it("Gives the identity for the opposite of the constant point", async () => {
        const w = await circuit.calculateWitness({ x: mod(-twoBase[0]), y: twoBase[1] }, true);
        await circuit.checkConstraints(w);
        await circuit.assertOut(w, { xout: 0n, yout: 1n });
    });
});

describe("JubjubPbk test", function () {
    this.timeout(100000);

    let circuit;

    before(async () => {
        circuit = await wasm_tester(
            path.join(__dirname, "circuits", "jubjubpbk_test.circom"),
            { prime: "bls12381" }
        );
    });

    it("Derives the public key of a private key", async () => {
        const keys = [
            0n,
            1n,
            2n,
            12345n,
            5487178737949191648716299522987738556541720215520612556107705075737560693560n,
            2177095034249523888705168165241224620440679373210329014887098101942733164030n,
            ORDER - 1n
        ];
        for (const k of keys) {
            const w = await circuit.calculateWitness({ in: k }, true);
            await circuit.checkConstraints(w);
            const expected = mul(BASE, k);
            await circuit.assertOut(w, { Ax: expected[0], Ay: expected[1] });
        }
    });

    it("Matches a known key pair", async () => {
        const w = await circuit.calculateWitness({ in: 12345n }, true);
        await circuit.assertOut(w, {
            Ax: 3881155519062847164714148222824780582616319739831544891655578163453220007068n,
            Ay: 23892874026334764797176806028130443531909377948611709149920972531170932332745n
        });
    });

    it("Rejects private keys that are not below the subgroup order", async () => {
        const keys = [
            ORDER, // would give the public key of 0
            ORDER + 12345n, // would give the public key of 12345
            (1n << 252n) - 1n,
            (1n << 252n) + 1n, // would pass a check on the low 252 bits alone
            (1n << 253n) - 1n,
            r - 1n
        ];
        for (const k of keys) {
            await assertFails(circuit.calculateWitness({ in: k }, true));
        }
    });
});
