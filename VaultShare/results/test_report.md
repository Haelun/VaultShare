# Functional & Security Test Evidence Report

- **Executed (UTC):** `2026-12-23T09:18:52.768745Z`
- **Environment:** `Windows 10 (AMD64)` | Python `3.10.11` | `cryptography` `50.0.1`
- **Summary:** **20/20 PASSED** (Total runtime: `0.457 s`)

## Reproduction Command

```bash
python -m unittest discover -s tests -v
python tests/run_all_tests.py
```

## Test Results Matrix

| ID | Category | Scenario & Expected Result | Status | Time (ms) |
|---|---|---|---|---:|
| `T01` | Normal Functionality | Normal functionality: encrypted keypair save/load and deterministic SHA-256 fingerprint. | **PASS** | 57.80 |
| `T02` | Normal Functionality | Normal functionality: Alice encrypts/signs text file; Bob verifies and recovers exact plaintext. | **PASS** | 2.75 |
| `T03` | Normal Functionality | Normal functionality: handles 0-byte empty files and 64 KB arbitrary binary payloads. | **PASS** | 2.48 |
| `T04` | Normal Functionality | Normal functionality: CLI keygen, fingerprint, send, inspect, and receive succeed end-to-end. | **PASS** | 230.19 |
| `T05` | Wrong Key / Credentials | Wrong key: unauthorized recipient (Charlie) cannot decrypt Bob's package. | **PASS** | 0.93 |
| `T06` | Wrong Key / Credentials | Wrong key: RSA-OAEP unwrapping fails if encrypted_key does not match recipient private key. | **PASS** | 1.60 |
| `T07` | Wrong Key / Credentials | Wrong key: verifying Alice's package using Charlie's public key is rejected. | **PASS** | 0.43 |
| `T08` | Wrong Key / Credentials | Wrong credentials: loading passphrase-encrypted private key with wrong passphrase fails. | **PASS** | 10.83 |
| `T09` | Data / Tag / Signature Tampering | Tampering: flipping 1 bit in ciphertext is detected and rejected. | **PASS** | 0.77 |
| `T10` | Data / Tag / Signature Tampering | Tampering: flipping 1 bit in GCM auth_tag is detected and rejected. | **PASS** | 0.53 |
| `T11` | Data / Tag / Signature Tampering | Tampering: flipping 1 bit in RSA-OAEP encrypted_key is detected and rejected. | **PASS** | 0.51 |
| `T12` | Data / Tag / Signature Tampering | Tampering: flipping 1 bit in RSA-PSS signature is detected and rejected. | **PASS** | 0.48 |
| `T13` | Data / Tag / Signature Tampering | Tampering: modifying header filename or expires_at invalidates signature and AAD. | **PASS** | 0.60 |
| `T14` | Data / Tag / Signature Tampering | Tampering (defense-in-depth): even if re-signed with sender key, AES-256-GCM rejects modified ciphertext/AAD. | **PASS** | 2.42 |
| `T15` | Application-Specific Threats | Application threat: replaying an already-accepted package is rejected by ReplayGuard. | **PASS** | 9.58 |
| `T16` | Application-Specific Threats | Application threat: package whose expires_at is in the past is rejected. | **PASS** | 0.80 |
| `T17` | Application-Specific Threats | Application threat: Charlie signs a forged package claiming Alice's sender_key_id. | **PASS** | 0.84 |
| `T18` | Application-Specific Threats | Application threat: modifying algorithm suite (e.g., to RC4) is rejected immediately. | **PASS** | 0.42 |
| `T19` | Application-Specific Threats | Application threat: path traversal filename '../../evil.txt' is neutralized on disk. | **PASS** | 9.14 |
| `T20` | Application-Specific Threats | Cryptographic property: encrypting identical plaintext twice produces distinct nonces and ciphertexts. | **PASS** | 1.21 |
