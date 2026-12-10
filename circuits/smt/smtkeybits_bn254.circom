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

/*
    SMTKeyBits for SMTVerifierGeneric in a circuit compiled for the default
    prime (bn128): the unique decomposition of a key in 254 bits.
 */
template SMTKeyBits() {
    signal input in;
    signal output out[254];

    component n2b = Num2Bits_strict();
    n2b.in <== in;
    for (var i=0; i<254; i++) out[i] <== n2b.out[i];
}
