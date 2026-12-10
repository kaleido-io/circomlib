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

include "../poseidon_bls12381.circom";

// The node hashes of a sparse merkle tree, with Poseidon over the scalar field
// of BLS12-381, as smthash_poseidon.circom has them for the field of BN254.
// For SMTVerifierGeneric, with smtkeybits_bls12381.circom.

// Hash1 = H(key | value | 1)
template SMTHash1() {
    signal input key;
    signal input value;
    signal output out;

    out <== Poseidon(3)([key, value, 1]);
}

// Hash2 = H(Hl | Hr)
template SMTHash2() {
    signal input L;
    signal input R;
    signal output out;

    out <== Poseidon(2)([L, R]);
}
