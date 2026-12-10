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

include "bitify.circom";
include "compconstant.circom";

/*
    The counterparts of AliasCheck and Num2Bits_strict for circuits compiled
    with --prime bls12381, where a field element takes 255 bits:

    r = 52435875175126190479447740508185965837690552500527637822603658699938581184513
 */

// Checks that the 255 bits, read as an integer with the least significant bit
// first, are below r
template AliasCheck_bls12381() {

    signal input in[255];

    // r - 1, which has its top bit (2^254) set
    var MAX = 52435875175126190479447740508185965837690552500527637822603658699938581184512;

    // CompConstant compares 254 bits to a constant. When the top bit is set,
    // the lower 254 bits must not be above r - 1 - 2^254. When it is not set,
    // the integer is below 2^254 < r.
    component compConstant = CompConstant(MAX - (1 << 254));

    for (var i=0; i<254; i++) in[i] ==> compConstant.in[i];

    in[254] * compConstant.out === 0;
}

// The unique decomposition of a field element in 255 bits
template Num2Bits_strict_bls12381() {
    signal input in;
    signal output out[255];

    component aliasCheck = AliasCheck_bls12381();
    component n2b = Num2Bits(255);
    in ==> n2b.in;

    for (var i=0; i<255; i++) {
        n2b.out[i] ==> out[i];
        n2b.out[i] ==> aliasCheck.in[i];
    }
}
