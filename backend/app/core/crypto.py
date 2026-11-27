import os
from typing import Optional
from cryptography.fernet import Fernet, InvalidToken
from app.core.logging import logger

PREFIX = "enc:fernet:"


class SecretCipher:
    """
    Symmetric encryption and decryption utility for secrets at rest using Fernet (AES-128-CBC + HMAC-SHA256).
    """

    def __init__(self, master_key: Optional[str] = None):
        key = master_key or os.getenv("SENTINEL_MASTER_KEY")
        self._fernet: Optional[Fernet] = None
        if key:
            try:
                # Ensure key is bytes
                if isinstance(key, str):
                    key_bytes = key.strip().encode("utf-8")
                else:
                    key_bytes = key
                self._fernet = Fernet(key_bytes)
            except Exception as e:
                logger.error(f"Failed to initialize SecretCipher with master key: {e}")
                self._fernet = None

    @staticmethod
    def generate_master_key() -> str:
        """Generate a cryptographically secure URL-safe base64-encoded 32-byte Fernet key."""
        return Fernet.generate_key().decode("utf-8")

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a plaintext secret into an armored 'enc:fernet:<token>' string."""
        if not self._fernet:
            raise ValueError("SecretCipher is not initialized with a valid master key.")
        token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")
        return f"{PREFIX}{token}"

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt an 'enc:fernet:<token>' string back to plaintext."""
        if not ciphertext or not ciphertext.startswith(PREFIX):
            return ciphertext

        if not self._fernet:
            raise ValueError(
                "Encrypted secret encountered but SENTINEL_MASTER_KEY is not configured."
            )

        token = ciphertext[len(PREFIX):]
        try:
            return self._fernet.decrypt(token.encode("utf-8")).decode("utf-8")
        except InvalidToken:
            raise ValueError("Invalid master key or corrupted ciphertext token.")


# Module singleton
cipher = SecretCipher()
