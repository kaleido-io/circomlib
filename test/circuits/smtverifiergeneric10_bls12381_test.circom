pragma circom 2.0.0;

// to be compiled with --prime bls12381

include "../../circuits/smt/smtkeybits_bls12381.circom";
include "../../circuits/smt/smtverifiergeneric.circom";

// Stand-ins for a hash over the scalar field of BLS12-381, which this library
// does not have. They are not hash functions: they only let the test build a
// tree. test/smtverifiergeneric.js has the same formulas.
template SMTHash1() {
    signal input key;
    signal input value;
    signal output out;

    signal s <== key + 2*value + 1;
    signal s2 <== s*s;
    signal s4 <== s2*s2;
    out <== s4*s + key;
}

template SMTHash2() {
    signal input L;
    signal input R;
    signal output out;

    signal s <== L + 3*R + 7;
    signal s2 <== s*s;
    signal s4 <== s2*s2;
    out <== s4*s + R;
}

component main = SMTVerifierGeneric(10);
