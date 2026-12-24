# Threat Model, Cryptographic Design, and Security Limitations

## 1. System Scope and Assets

The **Simple Secure File Sharing System (SFS)** protects confidential files exchanged between a **Sender (Alice)** and an **Authorized Recipient (Bob)** over an untrusted storage or transmission channel (e.g., email, cloud drive, chat app, or USB media).

Protected assets:
1. **File plaintext ($F$)** and its SHA-256 digest.
2. **Ephemeral File Encryption Key (FEK)** (256-bit random symmetric key per package).
3. **Package metadata header** (`package_id`, `sender_key_id`, `recipient_key_id`, `filename`, `created_at`, `expires_at`, `algorithms`).
4. **Long-term RSA private keys** stored locally on user devices.

## 2. Adversary Model (Dolev–Yao Active Network Attacker)

The adversary (Eve) is assumed to control the transport/storage medium completely and may:
- **Eavesdrop** on all `.sfs.json` packages (passive confidentiality attack).
- **Modify** any byte of the ciphertext, GCM authentication tag, wrapped key, header metadata, or signature (active integrity/tampering attack).
- **Impersonate** the sender by crafting forged packages or swapping sender identifiers (authenticity attack).
- **Replay** previously captured legitimate packages at a later time (replay attack).
- **Attempt downgrade or path traversal** by altering algorithm labels or setting malicious filenames such as `../../evil.txt`.

Out of scope for this prototype:
- Compromised sender/recipient operating systems (keyloggers, memory scraping, or stolen unencrypted private keys).
- Man-in-the-Middle (MITM) attacks during initial public-key exchange if users do not verify SHA-256 public key fingerprints out of band.

## 3. Threat-to-Control Mapping

| Threat | Security Requirement | Cryptographic / Engineering Control | Verification Test |
|---|---|---|---|
| Passive eavesdropping on stored/transmitted files | Confidentiality & IND-CPA | AES-256-GCM with fresh 256-bit FEK and 96-bit CSPRNG nonce per file; FEK wrapped with RSA-OAEP (SHA-256); plaintext SHA-256 hidden inside encrypted envelope | `T02`, `T05`, `T06`, `T20` |
| Unauthorized decryption by third party | Access control | RSA-OAEP key wrapping bound to recipient public key + `recipient_key_id` fingerprint check | `T05`, `T06` |
| Ciphertext, tag, key, or metadata tampering | Integrity & AEAD | Encrypt-then-Sign via RSA-PSS (SHA-256) over domain-separated digest + AES-256-GCM 128-bit authentication tag with canonical Header as AAD + embedded plaintext SHA-256 | `T09`–`T14` |
| Sender forgery / repudiation | Authenticity & Non-repudiation | RSA-PSS (SHA-256, `MAX_LENGTH` salt) verified *before* any decryption (Verify-then-Decrypt) | `T07`, `T12`, `T17` |
| Re-submission of old valid packages | Freshness / Anti-replay | Unique UUIDv4 `package_id` tracked in `ReplayGuard` cache + UTC `expires_at` TTL enforcement | `T15`, `T16` |
| Algorithm downgrade (e.g., to RC4/ECB) | Strict cipher suite enforcement | Whitelist check against `EXPECTED_ALGORITHMS` bound inside signed AAD header | `T18` |
| Local directory overwrite via malicious filename | Safe filesystem handling | Path sanitization via `Path(...).name` before writing decrypted output | `T19` |
| Offline theft of local private key file | Key-at-rest protection | Optional PKCS#8 passphrase encryption (`BestAvailableEncryption`) + `.gitignore` secret exclusion | `T01`, `T08` |

## 4. Cryptographic Parameters and Nonce/Key Management

- **Symmetric AEAD:** `AES-256-GCM` (NIST SP 800-38D), 256-bit ephemeral FEK (`os.urandom(32)`), 96-bit random nonce (`os.urandom(12)`), 128-bit tag. Because a brand-new FEK is generated for every single file, `(FEK, nonce)` reuse cannot occur across packages.
- **Key Encapsulation:** `RSA-OAEP` (RFC 8017) with `MGF1(SHA-256)` and `SHA-256`, default modulus `2048` bits (configurable to `3072` or `4096` bits), public exponent `e = 65537`.
- **Digital Signature:** `RSA-PSS` (RFC 8017) with `MGF1(SHA-256)`, `SHA-256`, and `PSS.MAX_LENGTH` salt, signing a domain-separated canonical digest (`SFS-v1-SIGN| || H(header) || H(encrypted_key) || nonce || H(ciphertext) || auth_tag`).
- **Hashing & Fingerprints:** `SHA-256` (NIST FIPS 180-4) for SubjectPublicKeyInfo DER key fingerprints and confidential in-envelope plaintext verification (checked with constant-time `hmac.compare_digest`).
- **Key Storage:** Private keys are serialized as PKCS#8 PEM (`0600` permissions on POSIX) and optionally encrypted with a user passphrase. Public keys use SubjectPublicKeyInfo PEM and should be authenticated out-of-band via `python main.py fingerprint`.

## 5. Known Security and Operational Limitations

1. **No Public Key Infrastructure (PKI) / Revocation:** Trust in public keys relies on manual out-of-band fingerprint verification (Trust-on-First-Use). There is no Certificate Authority (CA), X.509 certificate chain, or CRL/OCSP revocation mechanism.
2. **No Perfect Forward Secrecy (PFS):** Because the recipient uses a static RSA key pair, compromise of the recipient's long-term private key allows decryption of previously captured packages. Adding ephemeral X25519/ECDH key exchange would mitigate this in interactive protocols.
3. **No Streaming / Chunked Encryption:** Files are loaded into memory and Base64-encoded inside JSON, introducing ~33.3% storage overhead and limiting practical file sizes to available RAM. Production systems should use binary framing with chunked AEAD.
4. **Local Replay Cache Persistence:** Replay protection relies on a local JSON cache (`replay_cache.json`). Deleting or resetting the cache allows replay of still-unexpired packages; expired packages remain rejected by UTC timestamp checks.
5. **Memory Zeroization in Python:** Python's managed memory and garbage collector do not guarantee immediate scrubbing of sensitive byte buffers (e.g., FEK or passphrases) from RAM.
6. **Quantum Threat:** Classical RSA-2048/3072 is vulnerable to Shor's algorithm on future cryptographically relevant quantum computers; post-quantum migration (e.g., ML-KEM + ML-DSA) is noted as future work.
