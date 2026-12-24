# Simple Secure File Sharing System (SFS)

**Final Project — Cryptography and Information Security (`MKL1304132`)**  
Department of Informatics Engineering, Faculty of Engineering, University of Mataram

- **Student Name:** `Nyoman Adhi Dhira Purnomo` *(replace before submission)*
- **Student ID (NIM):** `F1D02410132` *(replace before submission)*
- **Lecturers:** Heri Wijayanto, S.T., M.T., Ph.D.; Ahmad Zafrullah Mardiansyah, S.T., M.Eng.
- **Release Tag:** `v1.0.0`

---

## 1. Objectives

This project designs, implements, and evaluates a lightweight, modular **Secure File Sharing System** prototype in Python that enables a sender (Alice) to share confidential files with an authorized recipient (Bob) over untrusted storage or networks while enforcing:

1. **Confidentiality** — Only the intended recipient can decrypt the file payload and its plaintext digest.
2. **Integrity** — Any 1-bit modification to the ciphertext, authentication tag, wrapped key, or metadata header is detected and rejected.
3. **Authenticity & Non-Repudiation** — The recipient cryptographically verifies that the package originated from the claimed sender.
4. **Freshness & Anti-Replay** — Expired packages and replayed deliveries are rejected automatically.

---

## 2. Features

- **Hybrid Authenticated Encryption (`Encrypt-then-Sign` / `Verify-then-Decrypt`)** combining symmetric AEAD with asymmetric key wrapping and digital signatures.
- **Passphrase-Protected RSA Key Management** (PKCS#8 PEM private keys, SPKI PEM public keys, and SHA-256 public key fingerprints).
- **Tamper-Evident Metadata Binding** via AES-GCM Additional Authenticated Data (AAD) and domain-separated RSA-PSS signatures.
- **Replay & Expiry Protection** via UUIDv4 `package_id` tracking (`ReplayGuard`) and UTC `expires_at` TTL enforcement.
- **Defense Against Application-Level Attacks** including algorithm downgrade attempts and filename path-traversal injection.
- **Simple Zero-Bloat CLI** (`keygen`, `fingerprint`, `send`, `inspect`, `receive`) with only one runtime dependency (`cryptography`).

---

## 3. Cryptographic Mechanisms and Parameters

Four modern, standardized cryptographic primitives are integrated via the audited `pyca/cryptography` library (OpenSSL backend):

| Primitive / Mechanism | Standard | Parameters | Security Role |
|---|---|---|---|
| **AES-256-GCM** | NIST SP 800-38D | 256-bit fresh FEK (`os.urandom(32)`), 96-bit random nonce (`os.urandom(12)`), 128-bit auth tag, Canonical JSON Header as AAD | File confidentiality, ciphertext/header integrity, IND-CPA |
| **RSA-OAEP** | RFC 8017 (PKCS #1 v2.2) | 2048-bit default (supports 3072 / 4096-bit), `e = 65537`, MGF1-SHA256, SHA-256 | Ephemeral FEK key encapsulation to intended recipient |
| **RSA-PSS** | RFC 8017 (PKCS #1 v2.2) | 2048/3072-bit, MGF1-SHA256, SHA-256, `MAX_LENGTH` salt | Package authenticity, integrity, and non-repudiation |
| **SHA-256** | NIST FIPS 180-4 | 256-bit digest | Public key SPKI fingerprints, domain-separated signing digest, confidential in-envelope plaintext verification |

> No deprecated or classical algorithms (such as RC4, DES, ECB, MD5, or SHA-1) are used anywhere in the application.

---

## 4. System Architecture

![System Architecture](docs/architecture.png)

- **Encrypt-then-Sign (Sender):** Computes `SHA-256(F)`, prepends it inside the plaintext envelope (keeping the plaintext hash confidential from passive observers), encrypts the envelope with `AES-256-GCM` using canonical header metadata as AAD, wraps the ephemeral 256-bit FEK using `RSA-OAEP`, and signs a domain-separated digest of all package components with `RSA-PSS`.
- **Verify-then-Decrypt (Recipient):** Validates protocol version, cipher suite whitelist, and sender/recipient key fingerprints; verifies the `RSA-PSS` signature *before* any decryption; enforces UTC expiry and `ReplayGuard` uniqueness; unwraps the FEK with `RSA-OAEP`; decrypts and verifies the `AES-256-GCM` tag and AAD; checks the embedded plaintext `SHA-256` in constant time; sanitizes the filename; and records `package_id`.

For the full Dolev–Yao threat model, data flow, and security limitations, see [docs/threat_model.md](docs/threat_model.md).

---

## 5. Prerequisites and Installation

### Prerequisites
- Python **3.10+**
- `pip`

### Installation

```bash
git clone <your-github-repo-url>
cd secure-file-sharing

# (Optional) Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Configuration (Optional)

Copy `.env.example` to `.env` if you want to customize defaults (never commit `.env` or `keys/`):

```bash
cp .env.example .env
```

Available settings in `.env.example`:
- `SFS_RSA_KEY_SIZE=2048` (`2048`, `3072`, or `4096`)
- `SFS_DEFAULT_TTL_SECONDS=86400` (24 hours)
- `SFS_MAX_CLOCK_SKEW_SECONDS=300` (5 minutes)
- `SFS_REPLAY_CACHE_PATH=replay_cache.json`

---

## 6. User Manual (CLI Usage)

### Quick One-Command Demo (No Persistent Keys Created)

```bash
python examples/demo_walkthrough.py
```

### Step-by-Step CLI Workflow

**1. Generate key pairs for Alice (sender) and Bob (recipient):**

```bash
python main.py keygen --name alice --out-dir keys --prompt-passphrase
python main.py keygen --name bob --out-dir keys --prompt-passphrase
```

*(Omit `--prompt-passphrase` for quick local testing without a passphrase.)*

**2. Verify public key fingerprints out of band:**

```bash
python main.py fingerprint --public-key keys/alice_public.pem
python main.py fingerprint --public-key keys/bob_public.pem
```

**3. Alice encrypts and signs a file for Bob:**

```bash
python main.py send \
  --input examples/sample_message.txt \
  --output secret.sfs.json \
  --sender-key keys/alice_private.pem \
  --recipient-pub keys/bob_public.pem \
  --ttl 3600
```

**4. Inspect public metadata without decrypting:**

```bash
python main.py inspect --package secret.sfs.json
```

**5. Bob verifies and decrypts the package:**

```bash
python main.py receive \
  --package secret.sfs.json \
  --out-dir received \
  --recipient-key keys/bob_private.pem \
  --sender-pub keys/alice_public.pem
```

If the same `secret.sfs.json` is passed to `receive` a second time, `ReplayGuard` rejects it with `ReplayAttackError`.

---

## 7. Testing and Benchmark Reproduction

### Functional & Security Test Suite (20 Test Cases)

Run the standard Python `unittest` suite or the automated report generator:

```bash
python -m unittest discover -s tests -v
python tests/run_all_tests.py
```

- **Recorded Result:** **20 / 20 PASSED** (`0` failures, `0.457 s` total runtime).
- Covers: Normal functionality (`T01`–`T04`), Wrong keys/passphrases (`T05`–`T08`), Ciphertext/Tag/Key/Signature/AAD tampering & defense-in-depth (`T09`–`T14`), and Application-specific threats (`T15`–`T20`: replay, expiry, impersonation, algorithm downgrade, path traversal, nonce uniqueness).
- Full recorded evidence: [results/test_report.md](results/test_report.md) and [results/test_results.json](results/test_results.json).

### Performance Benchmark

```bash
python tests/benchmark.py
python docs/generate_figures.py
```

Measured on Windows 10 (AMD64, 4-core Intel CPU), Python `3.10.11`, `cryptography 50.0.1`, `10` repetitions per size (1 KB to 10 MB):

| Payload Size | RSA-2048 Send (ms) | RSA-2048 Recv (ms) | RSA-2048 Throughput Send / Recv (MB/s) | RSA-3072 Send (ms) | RSA-3072 Recv (ms) | Package Overhead (%) |
|---|---:|---:|---:|---:|---:|---:|
| 1 KB | 0.364 | 0.365 | 2.68 / 2.68 | 0.969 | 0.957 | +165.92% |
| 10 KB | 0.419 | 0.420 | 23.29 / 23.27 | 0.877 | 0.905 | +46.60% |
| 100 KB | 0.974 | 1.020 | 100.24 / 95.70 | 1.470 | 1.547 | +34.66% |
| 1 MB | 6.061 | 6.615 | 164.99 / 151.17 | 7.490 | 7.833 | +33.46% |
| 5 MB | 28.045 | 31.047 | 178.28 / 161.05 | 27.824 | 30.683 | +33.36% |
| 10 MB | 56.326 | 61.364 | 177.54 / 162.96 | 56.479 | 60.796 | +33.35% |

![Performance Benchmark Chart](results/performance_chart.png)

Raw benchmark outputs: [results/benchmark_results.csv](results/benchmark_results.csv) and [results/benchmark_results.json](results/benchmark_results.json).

---

## 8. Repository Structure

```text
secure-file-sharing/
├── main.py                              # Root CLI entrypoint
├── requirements.txt                     # Dependency manifest
├── .env.example                         # Safe sample configuration
├── .gitignore                           # Blocks private keys, .env, and caches
├── README.md                            # Documentation & user manual
├── src/
│   ├── __init__.py
│   ├── __main__.py
│   ├── config.py                        # Cryptographic constants & .env loader
│   ├── exceptions.py                    # Structured error hierarchy
│   ├── keys.py                          # RSA keygen, PEM storage, SHA-256 fingerprints
│   ├── replay_guard.py                  # Persistent anti-replay package registry
│   ├── crypto_engine.py                 # AES-256-GCM + RSA-OAEP + RSA-PSS + SHA-256
│   └── cli.py                           # Command-line interface
├── tests/
│   ├── test_security_and_functional.py  # 20 positive & negative unit/security tests
│   ├── run_all_tests.py                 # Evidence generator (JSON + Markdown)
│   └── benchmark.py                     # Reproducible performance benchmark
├── results/
│   ├── test_report.md                   # Recorded test summary table
│   ├── test_results.json                # Machine-readable test results
│   ├── benchmark_results.csv            # Raw benchmark metrics
│   ├── benchmark_results.json           # Full benchmark metrics + environment info
│   └── performance_chart.png            # Latency & throughput plots
├── docs/
│   ├── architecture.png                 # High-resolution system diagram
│   ├── architecture.mmd                 # Mermaid diagram source
│   ├── generate_figures.py              # Reproducible figure generator
│   └── threat_model.md                  # Threat model, key mgmt & limitations
├── examples/
│   ├── sample_message.txt               # Sample input file
│   └── demo_walkthrough.py              # Automated 4-scenario live demonstration
└── paper/
    ├── build_paper.py                   # IEEE 2-column 4-page PDF builder
    └── FinalProject_StudentID.pdf       # Four-page conference paper (IEEE format)
```

---

## 9. Security Limitations

1. **Manual Public-Key Trust (No PKI/CA):** Recipients must verify sender/recipient key fingerprints out of band; certificate revocation (CRL/OCSP) is not implemented.
2. **No Perfect Forward Secrecy:** Compromising a recipient's long-term RSA private key enables decryption of past captured packages.
3. **In-Memory JSON + Base64 Framing:** Adds ~33.3% payload expansion and limits maximum file size to available RAM; production tools should use binary streaming AEAD chunks.
4. **Local Replay Cache Scope:** Clearing `replay_cache.json` resets replay history for still-unexpired packages.
5. **No Memory Zeroization / Quantum Resistance:** Python does not guarantee zeroing RAM buffers, and RSA is not post-quantum resistant.

---

## 10. AI Assistance Disclosure

In accordance with Section 11 (*Academic Integrity and AI Use*) of the RTM assignment guidelines, AI assistance (Antigravity / Gemini) was used as a development and writing aid during project scaffolding, modular code structuring, test-case organization, and IEEE paper formatting. All cryptographic designs, code paths, references, and experimental outputs were verified and executed directly on the local machine (`20/20` unit/security tests and `10`-repetition performance benchmarks recorded in `results/` without fabricated data).
