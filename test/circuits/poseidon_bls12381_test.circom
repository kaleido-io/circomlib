pragma circom 2.1.0;

// to be compiled with --prime bls12381

include "../../circuits/poseidon_bls12381.circom";

// out[n - 1] is the hash of the first n inputs
template PoseidonAllWidths() {
    signal input in[5];
    signal output out[5];

    component h[5];
    for (var n = 1; n <= 5; n++) {
        h[n - 1] = Poseidon(n);
        for (var i = 0; i < n; i++) {
            h[n - 1].inputs[i] <== in[i];
        }
        out[n - 1] <== h[n - 1].out;
    }
}

component main = PoseidonAllWidths();
