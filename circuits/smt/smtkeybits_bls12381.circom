/*
    Copyright 2018 0KIMS association.

    This file is part of circom (Zero Knowledge Circuit Compiler).

    circom is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    circom is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with circom. If not, see <https://www.gnu.org/licenses/>.
*/

pragma circom 2.0.0;

include "../bitify.circom";
include "../compconstant.circom";

/*
    SMTKeyBits for SMTVerifierGeneric in a circuit compiled with
    --prime bls12381: the unique decomposition of a key in 255 bits.

    This is the check of Num2Bits_strict_bls12381 (bitify_bls12381.circom),
    written out here so that the template adds no signals of its own.
 */
template SMTKeyBits() {
    signal input in;
    signal output out[255];

    // r - 1, which has its top bit (2^254) set
    var MAX = 52435875175126190479447740508185965837690552500527637822603658699938581184512;

    out <== Num2Bits(255)(in);

    // With the top bit set, the lower 254 bits must not be above r - 1 - 2^254
    component lowAboveMax = CompConstant(MAX - (1 << 254));
    for (var i = 0; i < 254; i++) {
        lowAboveMax.in[i] <== out[i];
    }
    out[254] * lowAboveMax.out === 0;
}
