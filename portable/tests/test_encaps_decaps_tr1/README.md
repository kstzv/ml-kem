# ML-KEM ACVP FIPS203-tr1 Test

This test verifies the functional correctness of the ML-KEM implementation against the NIST ACVP FIPS203-tr1 test vectors.

## Test coverage

All three parameter sets (ML-KEM-512, ML-KEM-768, and ML-KEM-1024) are covered:

- Standalone and pooled encapsulation.
- Decapsulation using expanded private keys.
- Decapsulation using seed-based private keys (`d || z`).
- Implicit rejection.
- Encapsulation and decapsulation key validation.
- Repeated use of preallocated contexts.

## Test vectors

The original JSON test vectors were obtained from the official NIST Automated Cryptographic Validation Protocol (ACVP) Server repository:

https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203-tr1 (Received on December 13, 2026)

The JSON files are stored in the `vectors/` directory.

By default, the test uses `internalProjection.json`.

## Requirements

- C11-compatible compiler.
- GNU Make.
- Jansson library.

## Build and run

    make
    ./test
    make clean

Set `FULL_MATRIX=0` or `FULL_MATRIX=1` in the Makefile to select the implementation configuration.

## Test results

| Configuration | Total | Passed | Failed |
|---|---:|---:|---:|
| FULL_MATRIX=0 | 261 | 261 | 0 |
| FULL_MATRIX=1 | 261 | 261 | 0 |
| **Total** | **522** | **522** | **0** |

All 261 test vectors pass in both configurations.

The test uses the standard public ML-KEM API without enabling `ML_KEM_TEST`.

Passing these test vectors does not constitute official NIST certification.
