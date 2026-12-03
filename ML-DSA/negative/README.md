# ML-DSA-65 negative and edge-case verification vectors

Verification test vectors for ML-DSA-65 (FIPS 204) that target input classes absent from the two public sets most
implementations run: the Wycheproof `mldsa_65_verify_test.json` file (210 cases) and the NIST ACVP ML-DSA sigVer
vectors (60 ML-DSA-65 cases). Every expected verdict is fixed by a named algorithm and step of FIPS 204 (August 2024),
recorded in the `clause` field of each test.

Contributed by [Tyche Institute](https://tyche.institute). All test vectors in this directory are made available
under the terms of [CC0 1.0](http://creativecommons.org/publicdomain/zero/1.0).

## Files

| File | Cases | Content |
|---|---|---|
| `ML-DSA-65-negative.json` | 95 (81 invalid, 14 valid controls) in 29 groups | Full set: pure ML-DSA with and without a context string, plus one HashML-DSA group |
| `ML-DSA-65-negative-noctx.json` | 68 (56 invalid, 12 valid) in 28 groups | The same classes with an empty context only, for wrappers that expose no context parameter; no HashML-DSA group |

Public keys only; the 4 test keys come from fixed seeds that are not published.

## Format

Wycheproof `mldsa_verify_schema.json` (`testGroups[].publicKey`, `tests[].{tcId,comment,flags,msg,ctx,sig,result}`,
hex), with 2 extensions:

* `clause` on every test: the FIPS 204 algorithm and step that decides the expected result.
* Groups of type `HashMlDsaVerify` (full file only): tests carry `ph` (the pre-hashed message) and `hashAlg`
  (`SHA-512`, …); a consumer of the plain Wycheproof schema skips the group by its type.

Two rules for runners:

* Run tests in file order. Tests 1–7 (`SameRhoDifferentT1`) are a sequence: a verifier that caches `t1` or `tr` by
  `rho` passes test 1 and then wrongly accepts test 2.
* Cases flagged `ZeroPublicKey` are **valid**: FIPS 204 Algorithm 8 has no check on `t1`, so a signature under
  `rho ‖ t1 = 0` verifies by construction (Wycheproof uses the same convention).

## Classes

Context mismatch; pure/pre-hash confusion (a pure-mode case that verifies under another framing, a pre-hash case
that verifies as pure or as internal); internal-interface confusion (`M'` without the domain separator); other
parameter set (ML-DSA-44 / ML-DSA-87 lengths offered to an ML-DSA-65 verifier); wrong lengths and truncation of
key, message and signature, including empty key, empty message and empty signature; `c~` all zero and all ones;
`z` exactly at and one above the bound `γ1 − β`; hint encodings: too many hints, exactly ω hints, non-increasing
indices, equal index across polynomials, trailing garbage in the hint block; same `rho` with a different `t1` and
the converse; wrong pre-hash identifier or pre-hash length. The `notes` object of each file defines every flag.

Of these, the following had 0 occurrences in the 270 public cases named above (scan of 2026-12-02): other
parameter-set lengths, other wrong lengths (except empty), empty signature, empty public key, an invalid pure case
that verifies under an alternative context or through the internal interface, a pre-hash case that verifies as
pure, as internal or under another hash, and an all-zero `c~`.

## What answered them

Seven verifiers agree with every expected verdict and with each other (0 disagreements, run of 2026-12-02):
mldsa-native 2.1.0, OpenSSL 3.5.10 libcrypto, wolfCrypt 5.9.4, BoringSSL 0.20261105.0 (all four on armhf, Alpine
3.21), pyca/cryptography 49.0.0, @noble/post-quantum 0.6.1, and a TypeScript wrapper around noble without a context
parameter (the `noctx` file). Where a library's API takes fixed-size arrays, the wrong-length cases are refused by
the calling program rather than the library.

Against 7 deliberately wrong verifiers derived from a plain-Python FIPS 204 reference (lax hint decoding, `z` bound
with `<=`, `t1`/`tr` cached by `rho`, no length check, …), the full file kills all 7; the lab's flattened copy of the
public sets kills 5.

A generator reproduces both files deterministically from the 4 seeds; the structure of the cases (comments,
clauses, flags, lengths) is independent of the seeds, the key and signature bytes are not.
