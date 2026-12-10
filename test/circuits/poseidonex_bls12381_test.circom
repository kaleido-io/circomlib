pragma circom 2.1.0;

// to be compiled with --prime bls12381

include "../../circuits/poseidon_bls12381.circom";

component main = PoseidonEx(4, 5);
