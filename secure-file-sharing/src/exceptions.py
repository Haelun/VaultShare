"""Custom exception hierarchy for the Secure File Sharing System."""


class SFSError(Exception):
    """Base exception for all Secure File Sharing errors."""


class KeyLoadError(SFSError):
    """Raised when a cryptographic key cannot be loaded or decrypted."""


class PackageFormatError(SFSError):
    """Raised when a package file is malformed or uses unsupported parameters."""


class SenderMismatchError(SFSError):
    """Raised when the package sender fingerprint does not match the expected key."""


class RecipientMismatchError(SFSError):
    """Raised when the package recipient fingerprint does not match the local key."""


class SignatureVerificationError(SFSError):
    """Raised when the RSA-PSS digital signature verification fails."""


class PackageExpiredError(SFSError):
    """Raised when the package timestamp is expired or invalid."""


class ReplayAttackError(SFSError):
    """Raised when a previously processed package ID is replayed."""


class DecryptionError(SFSError):
    """Raised when RSA-OAEP unwrapping or AES-256-GCM decryption/authentication fails."""


class IntegrityError(SFSError):
    """Raised when the decrypted plaintext SHA-256 digest verification fails."""
