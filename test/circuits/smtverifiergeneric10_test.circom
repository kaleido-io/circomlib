pragma circom 2.0.0;

include "../../circuits/smt/smthash_poseidon.circom";
include "../../circuits/smt/smtkeybits_bn254.circom";
include "../../circuits/smt/smtverifiergeneric.circom";

component main = SMTVerifierGeneric(10);
