"""Simple Secure File Sharing System (SFS).

A modular cryptographic prototype providing confidentiality, integrity,
authenticity, non-repudiation, and replay protection using:
- AES-256-GCM (Authenticated Encryption with Associated Data)
- RSA-OAEP with SHA-256 (Hybrid Key Encapsulation)
- RSA-PSS with SHA-256 (Digital Signature)
- SHA-256 (Digest Verification and Public Key Fingerprints)
"""

__version__ = "1.0.0"
