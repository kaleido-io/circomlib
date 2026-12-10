// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
pragma circom 2.1.0;

include "./poseidon_bls12381_constants.circom";

// Poseidon over the scalar field of BLS12-381, for circuits compiled with
// --prime bls12381: the x^5 S-box, 8 full rounds, 56 partial rounds for up to 4
// inputs and 57 for 5, and the constants of the Grain LFSR procedure of the
// Poseidon paper (scripts/poseidon_bls12381).
//
// Poseidon and PoseidonEx have the names and the signals of the templates of
// poseidon.circom, which are for the scalar field of BN254 (they compile for
// another field, but with constants that were not generated for it). A circuit
// includes one file or the other, never both.
//
// This is the plain permutation: poseidon.circom uses a rearranged one, which
// gives the same constraints with fewer linear combinations to compute.

template PoseidonSbox() {
    signal input in;
    signal output out;
    signal in2 <== in * in;
    signal in4 <== in2 * in2;
    out <== in4 * in;
}

// The permutation: the state starts as [initialState, ...inputs] and the first
// nOuts state elements are returned.
//
// Only the S-boxes take multiplications (3 each); the round constant additions
// and the MDS mixing are carried as linear combinations.
template PoseidonEx(nInputs, nOuts) {
    signal input inputs[nInputs];
    signal input initialState;
    signal output out[nOuts];

    var t = nInputs + 1;
    var roundsF = 8;
    var roundsP = POSEIDON_ROUNDS_P(t);
    var C[(roundsF + roundsP) * t] = POSEIDON_C(t);
    var M[t][t] = POSEIDON_M(t);

    component fullSbox[roundsF][t];
    component partialSbox[roundsP];

    var state[t];
    var mixed[t];
    state[0] = initialState;
    for (var i = 0; i < nInputs; i++) {
        state[i + 1] = inputs[i];
    }

    var full = 0;
    var partial = 0;
    for (var r = 0; r < roundsF + roundsP; r++) {
        for (var i = 0; i < t; i++) {
            state[i] += C[r * t + i];
        }
        if (r < roundsF \ 2 || r >= roundsF \ 2 + roundsP) {
            for (var i = 0; i < t; i++) {
                fullSbox[full][i] = PoseidonSbox();
                fullSbox[full][i].in <== state[i];
                state[i] = fullSbox[full][i].out;
            }
            full++;
        } else {
            partialSbox[partial] = PoseidonSbox();
            partialSbox[partial].in <== state[0];
            state[0] = partialSbox[partial].out;
            partial++;
        }
        for (var i = 0; i < t; i++) {
            mixed[i] = 0;
            for (var j = 0; j < t; j++) {
                mixed[i] += M[i][j] * state[j];
            }
        }
        for (var i = 0; i < t; i++) {
            state[i] = mixed[i];
        }
    }

    for (var i = 0; i < nOuts; i++) {
        out[i] <== state[i];
    }
}

// The Poseidon hash: the first element of the permuted state [0, ...inputs].
template Poseidon(nInputs) {
    signal input inputs[nInputs];
    signal output out;

    component ex = PoseidonEx(nInputs, 1);
    ex.initialState <== 0;
    ex.inputs <== inputs;
    out <== ex.out[0];
}
