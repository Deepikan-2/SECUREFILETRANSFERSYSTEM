import os
import hashlib
from cryptography.fernet import Fernet

KEY_FILE = "secret.key"


def generate_key():
    """Generate and save a new encryption key."""
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    print(f"[ENCRYPT] New encryption key generated → {KEY_FILE}")
    return key


def load_key():
    """Load the encryption key from file, generate if missing."""
    if not os.path.exists(KEY_FILE):
        return generate_key()
    with open(KEY_FILE, "rb") as f:
        return f.read()


def encrypt_file(filepath):
    """
    Encrypt a file in-place.
    Returns the encrypted filepath (same path, .enc extension added).
    """
    key = load_key()
    fernet = Fernet(key)

    with open(filepath, "rb") as f:
        original_data = f.read()

    encrypted_data = fernet.encrypt(original_data)

    enc_path = filepath + ".enc"
    with open(enc_path, "wb") as f:
        f.write(encrypted_data)

    # Remove original unencrypted file
    os.remove(filepath)
    print(f"[ENCRYPT] File encrypted → {enc_path}")
    return enc_path


def decrypt_file(enc_filepath, output_path=None):
    """
    Decrypt an encrypted file.
    Returns the decrypted file path.
    """
    key = load_key()
    fernet = Fernet(key)

    with open(enc_filepath, "rb") as f:
        encrypted_data = f.read()

    try:
        decrypted_data = fernet.decrypt(encrypted_data)
    except Exception as e:
        print(f"[ENCRYPT] Decryption failed: {e}")
        return None

    # Remove .enc extension for output
    if output_path is None:
        output_path = enc_filepath.replace(".enc", "")

    with open(output_path, "wb") as f:
        f.write(decrypted_data)

    print(f"[ENCRYPT] File decrypted → {output_path}")
    return output_path


def hash_file(filepath):
    """
    Compute SHA-256 hash of a file for integrity verification.
    """
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception as e:
        print(f"[HASH] Failed to hash {filepath}: {e}")
        return ""


def get_file_size(filepath):
    """Return file size in bytes."""
    try:
        return os.path.getsize(filepath)
    except:
        return 0
