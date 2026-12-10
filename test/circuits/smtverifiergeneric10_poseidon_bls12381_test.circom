pragma circom 2.1.0;

// to be compiled with --prime bls12381

include "../../circuits/smt/smthash_poseidon_bls12381.circom";
include "../../circuits/smt/smtkeybits_bls12381.circom";
include "../../circuits/smt/smtverifiergeneric.circom";

component main = SMTVerifierGeneric(10);
