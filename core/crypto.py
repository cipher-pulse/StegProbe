import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16           # 128-bit random salt (unique per encryption)
NONCE_SIZE = 12          # 96-bit random nonce (recommended for AES-GCM)
TAG_SIZE = 16            # AESGCM always appends a 128-bit (16-byte) auth tag
KEY_SIZE = 32            # 256-bit AES key
KDF_ITERATIONS = 600_000 # OWASP recommendation for PBKDF2-HMAC-SHA256


def derive_key(password, salt):
    """Turn a user password and random salt into a 32-byte AES-256 key."""
    if not password:
        raise ValueError("Password cannot be empty.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_payload(payload_bytes, password):
    """Encrypt raw payload bytes with AES-256-GCM. Returns salt + nonce + ciphertext+tag."""
    if not isinstance(payload_bytes, bytes):
        raise TypeError("payload_bytes must be raw bytes.")

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = derive_key(password, salt)

    ciphertext = AESGCM(key).encrypt(nonce, payload_bytes, None)
    return salt + nonce + ciphertext


def decrypt_payload(encrypted_blob, password):
    """Decrypt and authenticate a blob produced by encrypt_payload()."""
    if not isinstance(encrypted_blob, bytes):
        raise TypeError("encrypted_blob must be raw bytes.")

    min_length = SALT_SIZE + NONCE_SIZE + TAG_SIZE
    if len(encrypted_blob) < min_length:
        raise ValueError("Encrypted data is too short or corrupted.")

    salt = encrypted_blob[:SALT_SIZE]
    nonce = encrypted_blob[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    ciphertext = encrypted_blob[SALT_SIZE + NONCE_SIZE :]
    key = derive_key(password, salt)

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as error:
        raise ValueError("Wrong password or corrupted encrypted data.") from error