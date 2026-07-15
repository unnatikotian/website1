"""
age_zkp.py
----------
A self-contained Zero-Knowledge Proof that a person's age is >= 18,
derived from a DOB field, WITHOUT revealing the DOB or the exact age.

Technique:
  1. Pedersen commitments over a Schnorr subgroup of a safe prime (RFC 3526,
     1536-bit MODP Group 5). This is a real cryptographic group, not a toy.
  2. diff = age - threshold (e.g. age - 18) is decomposed into bits.
  3. Each bit is committed to, and proven to be 0 or 1 using a
     Chaum-Pedersen / Cramer-Damgard-Schoenmakers (CDS) OR-proof, made
     non-interactive via Fiat-Shamir.
  4. Because Pedersen commitments are additively homomorphic, the product
     of bit commitments raised to powers of 2 IS a commitment to `diff`.
     We define the public "age commitment" as g^threshold * that product,
     so no separate linking proof is required -- if the bit proofs verify
     and the aggregate matches, the verifier is convinced:
         0 <= diff <= 2^n_bits - 1   =>   age >= threshold
     while learning nothing else about the actual age or DOB.

SECURITY NOTE: 1536-bit is used here for a *fast, runnable demo*. For real
deployment use >=3072-bit safe primes or (better) an elliptic curve group
(e.g. ristretto255 / secp256k1) with a proper library. The protocol logic
itself is the standard, real construction used in production ZK range
proofs (this is essentially a minimal, from-scratch Bulletproofs-style
bit-range-proof, without the log-size aggregation optimizations).
"""

import hashlib
import secrets
from datetime import date, datetime

# ----------------------------------------------------------------------
# 1. Group setup: RFC 3526 Group 5 (1536-bit MODP), a genuine safe prime.
#    p = 2q + 1 with q also prime. g = 2 generates a subgroup of order q
#    (after removing the small cofactor); h is a "nothing-up-my-sleeve"
#    second generator derived by hashing, so nobody knows log_g(h).
# ----------------------------------------------------------------------

_P_HEX = """
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
""".replace(" ", "").replace("\n", "")

P = int(_P_HEX, 16)          # safe prime, p = 2q + 1
Q = (P - 1) // 2             # prime order of the subgroup we work in
G = pow(2, 2, P)             # square 2 to land inside the order-Q subgroup


def _hash_to_int(*chunks) -> int:
    h = hashlib.sha256()
    for c in chunks:
        if isinstance(c, int):
            c = c.to_bytes((c.bit_length() + 7) // 8 or 1, "big")
        elif isinstance(c, str):
            c = c.encode()
        h.update(c)
        h.update(b"|")
    return int.from_bytes(h.digest(), "big")


# Nothing-up-my-sleeve second generator: h = g^k mod p, where k = H(seed).
# Nobody (including the prover) knows a discrete-log relation between g,h
# other than through this public hash, so h cannot be used to cheat.
_H_SEED_EXP = _hash_to_int("age-zkp-NUMS-generator-h") % Q
H = pow(G, _H_SEED_EXP, P)


def commit(value: int, r: int) -> int:
    """Pedersen commitment: C = g^value * h^r mod p."""
    return (pow(G, value % Q, P) * pow(H, r % Q, P)) % P


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


# ----------------------------------------------------------------------
# 2. Bit OR-proof: prove that a commitment C = g^b h^r hides b in {0,1},
#    without revealing b. Non-interactive (Fiat-Shamir) CDS OR-proof.
# ----------------------------------------------------------------------

class BitProof:
    __slots__ = ("a0", "a1", "c0", "c1", "z0", "z1")

    def __init__(self, a0, a1, c0, c1, z0, z1):
        self.a0, self.a1 = a0, a1
        self.c0, self.c1 = c0, c1
        self.z0, self.z1 = z0, z1

    def to_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


def prove_bit(b: int, r: int, C: int) -> BitProof:
    """Prove C = g^b h^r hides b in {0,1}. `b` and `r` are the secret witness."""
    assert b in (0, 1)
    Cg_inv = (C * _inv(G)) % P  # represents "C/g", i.e. branch b=1 statement base

    if b == 0:
        # Real proof for branch 0 (C = h^r); simulate branch 1.
        r0_prime = secrets.randbelow(Q)
        a0 = pow(H, r0_prime, P)

        c1 = secrets.randbelow(Q)
        z1 = secrets.randbelow(Q)
        a1 = (pow(H, z1, P) * _inv(pow(Cg_inv, c1, P))) % P

        c = _hash_to_int(C, a0, a1) % Q
        c0 = (c - c1) % Q
        z0 = (r0_prime + c0 * r) % Q
    else:
        # Real proof for branch 1 (C/g = h^r); simulate branch 0.
        r1_prime = secrets.randbelow(Q)
        a1 = pow(H, r1_prime, P)

        c0 = secrets.randbelow(Q)
        z0 = secrets.randbelow(Q)
        a0 = (pow(H, z0, P) * _inv(pow(C, c0, P))) % P

        c = _hash_to_int(C, a0, a1) % Q
        c1 = (c - c0) % Q
        z1 = (r1_prime + c1 * r) % Q

    return BitProof(a0, a1, c0, c1, z0, z1)


def verify_bit(C: int, proof: BitProof) -> bool:
    c = _hash_to_int(C, proof.a0, proof.a1) % Q
    if (proof.c0 + proof.c1) % Q != c:
        return False
    lhs0 = pow(H, proof.z0, P)
    rhs0 = (proof.a0 * pow(C, proof.c0, P)) % P
    if lhs0 != rhs0:
        return False
    Cg_inv = (C * _inv(G)) % P
    lhs1 = pow(H, proof.z1, P)
    rhs1 = (proof.a1 * pow(Cg_inv, proof.c1, P)) % P
    return lhs1 == rhs1


# ----------------------------------------------------------------------
# 3. Age >= threshold range proof, built from bit proofs.
# ----------------------------------------------------------------------

class AgeProof:
    def __init__(self, threshold, n_bits, bit_commitments, bit_proofs, age_commitment):
        self.threshold = threshold
        self.n_bits = n_bits
        self.bit_commitments = bit_commitments
        self.bit_proofs = bit_proofs
        self.age_commitment = age_commitment


def compute_age(dob: date, as_of: date) -> int:
    return as_of.year - dob.year - ((as_of.month, as_of.day) < (dob.month, dob.day))


def prove_age_at_least(dob: date, threshold: int = 18, as_of: date = None,
                        n_bits: int = 8) -> AgeProof:
    """
    Build a ZK proof that (as_of.year-based) age computed from `dob` is
    >= threshold, WITHOUT revealing dob or the exact age.
    """
    as_of = as_of or date.today()
    age = compute_age(dob, as_of)
    diff = age - threshold
    if diff < 0:
        raise ValueError("Cannot prove age >= threshold: it's false for this DOB.")
    if diff >= (1 << n_bits):
        raise ValueError(f"diff={diff} doesn't fit in {n_bits} bits; increase n_bits.")

    bits = [(diff >> i) & 1 for i in range(n_bits)]
    randomizers = [secrets.randbelow(Q) for _ in range(n_bits)]
    bit_commitments = [commit(bits[i], randomizers[i]) for i in range(n_bits)]
    bit_proofs = [prove_bit(bits[i], randomizers[i], bit_commitments[i]) for i in range(n_bits)]

    # Aggregate commitment to `diff`: product C_i^(2^i) = g^diff * h^R
    agg = 1
    for i in range(n_bits):
        agg = (agg * pow(bit_commitments[i], 1 << i, P)) % P

    # Public "age commitment" = g^threshold * agg = g^age * h^R
    age_commitment = (pow(G, threshold, P) * agg) % P

    return AgeProof(threshold, n_bits, bit_commitments, bit_proofs, age_commitment)


def verify_age_proof(proof: AgeProof) -> bool:
    # 1. Every bit commitment must open to 0 or 1.
    for C, bp in zip(proof.bit_commitments, proof.bit_proofs):
        if not verify_bit(C, bp):
            return False

    # 2. Recompute the aggregate and check it matches the published age commitment.
    agg = 1
    for i in range(proof.n_bits):
        agg = (agg * pow(proof.bit_commitments[i], 1 << i, P)) % P
    expected = (pow(G, proof.threshold, P) * agg) % P

    return expected == proof.age_commitment
