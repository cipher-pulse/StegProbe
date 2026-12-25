import secrets
import struct
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16            # 128-bit random salt (unique per encryption)
NONCE_SIZE = 12           # 96-bit random nonce (recommended for AES-GCM)
TAG_SIZE = 16             # AESGCM always appends a 128-bit (16-byte) auth tag
KEY_SIZE = 32             # 256-bit AES key
KDF_ITERATIONS = 600_000  # OWASP recommendation for PBKDF2-HMAC-SHA256

PACKET_MAGIC = b"STGP"
PACKET_VERSION = 1
FLAG_ENCRYPTED = 0x01
HEADER_FORMAT = ">4sBBII"  # magic (4B), version (1B), flags (1B), body_len (4B), crc32 (4B)
PACKET_HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 14 bytes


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


def pack_packet(payload_bytes, password=None):
    """Wrap payload bytes (optionally encrypted) in a 14-byte STGP header with CRC32."""
    if not isinstance(payload_bytes, bytes):
        raise TypeError("payload_bytes must be raw bytes.")

    flags = 0
    if password is not None:
        flags |= FLAG_ENCRYPTED
        body = encrypt_payload(payload_bytes, password)
    else:
        body = payload_bytes

    crc = zlib.crc32(body) & 0xFFFFFFFF
    header = struct.pack(
        HEADER_FORMAT, PACKET_MAGIC, PACKET_VERSION, flags, len(body), crc
    )
    return header + body


def unpack_packet(packet_bytes, password=None):
    """Validate the STGP header and CRC32 checksum, then decrypt if flagged."""
    if not isinstance(packet_bytes, bytes):
        raise TypeError("packet_bytes must be raw bytes.")

    if len(packet_bytes) < PACKET_HEADER_SIZE:
        raise ValueError("Data is too short to contain a StegProbe packet header.")

    magic, version, flags, body_len, expected_crc = struct.unpack(
        HEADER_FORMAT, packet_bytes[:PACKET_HEADER_SIZE]
    )
    if magic != PACKET_MAGIC:
        raise ValueError("Not a valid StegProbe packet (missing STGP signature).")
    if version != PACKET_VERSION:
        raise ValueError(f"Unsupported StegProbe packet version: {version}.")

    body = packet_bytes[PACKET_HEADER_SIZE:]
    if len(body) != body_len:
        raise ValueError("StegProbe packet length mismatch (data may be truncated).")

    actual_crc = zlib.crc32(body) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ValueError("CRC32 checksum mismatch (hidden data is corrupted).")

    if flags & FLAG_ENCRYPTED:
        if password is None:
            raise ValueError("This payload is encrypted. Provide --password to extract it.")
        return decrypt_payload(body, password)

    return body