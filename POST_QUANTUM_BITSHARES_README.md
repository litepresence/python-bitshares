# post-quantum-bitshares Branch — Deviation Register (python-bitshares)

This branch carries the Python SDK for BTS-PQ-1 (WP-P0..P2) and BTS-PQ-S1 (WP-S1-G, WP-K5, WP-K6).

## External Standards Deviations

| ID | Standard | Deviation | Rationale | Status |
|----|----------|-----------|-----------|--------|
| D-PY-01 | FIPS 204 | ML-DSA-87 signature uses raw 65-byte (no length prefix) | Core C++ signature_type is exactly 65 bytes; Python matches wire format | Documented |
| D-PY-02 | SP 800-56C | ML-KEM-1024 uses pure Python (not OpenSSL binding) | Avoids native dependency; cross-platform compatibility | Documented |

## A3 Repair Specification Deviations

| ID | A3 Section | Deviation | Rationale | Status |
|----|------------|-----------|-----------|--------|
| D-PY-03 | §2.5 | No AWS-LC backend in Python | Python bindings for AWS-LC not available | Documented |
| D-PY-04 | CE-cont-02/03 | Bare `except:` at bitshares.py:2195; hard-coded "2592 bytes" | Pre-existing; FIXME filed as M-11 | Open |

## S1 Stealth/Track-B Deviations

| ID | Spec | Deviation | Rationale | Status |
|----|------|-----------|-----------|--------|
| D-PY-05 | BSIP-113 | BlindFactor class uses raw 32-byte SHA-256 (no varint prefix) | Matches core fc::sha256/blind_factor_type serialization | Implemented |
| D-PY-06 | BSIP-116 | stealth_swap_operation (op 125) not implemented | Swap removed per D-10 | Implemented |
| D-PY-07 | BSIP-113 | Key_claim_operation wire fix: removed erroneous `extensions` field | Core does not have extensions field; fixed in d1bed74 | Fixed |

## Gate G1 Status

Same as core — all external conditions blocked pending coordination.

## Test Status

- 257 tests passing (including all PQ fidelity tests)
- 31 stealth operation classes (ops 86-125) with correct IDs
- CLI tests: 3 pre-existing failures in test_pq_cli.py (documented)
- Wire fixtures: cases 1, 7, 8, 11, 12 PASS

## Build Requirements

- Python 3.12
- pip install -e . pytest
- PYTHONPATH=. python3 -m pytest tests/ -v --timeout=120

## Merge Target

`bitshares/python-bitshares` `post-quantum-bitshares` via git proxy.