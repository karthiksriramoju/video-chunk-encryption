
import os
import time
import psutil
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend


# =========================
# CONFIGURATION
# =========================

DEFAULT_CHUNK_SIZE = 1 * 1024 * 1024  # 1 MB
AES_KEY_SIZE = 32
IV_SIZE = 16


# =========================
# METRICS HELPERS
# =========================

process = psutil.Process(os.getpid())

def memory_mb():
    return process.memory_info().rss / (1024 * 1024)

def log_memory(tag):
    print(f"[{tag}] Memory Usage: {memory_mb():.2f} MB")


# =========================
# CRYPTO UTILITIES
# =========================

def derive_chunk_key(master_key: bytes, index: int) -> bytes:
    h = hmac.HMAC(master_key, hashes.SHA256(), backend=default_backend())
    h.update(index.to_bytes(4, "big"))
    return h.finalize()


def encrypt_chunk(chunk: bytes, key: bytes):
    iv = os.urandom(IV_SIZE)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(chunk) + encryptor.finalize()
    return encrypted, iv


def decrypt_chunk(chunk: bytes, key: bytes, iv: bytes):
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(chunk) + decryptor.finalize()


# =========================
# STREAMING ENCRYPTION
# =========================

def encrypt_file_stream(input_path, output_path, master_key):
    chunk_count = 0
    first_chunk_size = None
    last_chunk_size = None

    log_memory("Before encryption")
    start_time = time.time()

    with open(input_path, "rb") as infile, open(output_path, "wb") as outfile:
        index = 0

        while True:
            chunk = infile.read(DEFAULT_CHUNK_SIZE)
            if not chunk:
                break

            if first_chunk_size is None:
                first_chunk_size = len(chunk)
            last_chunk_size = len(chunk)

            key = derive_chunk_key(master_key, index)
            encrypted, iv = encrypt_chunk(chunk, key)

            # Write metadata + encrypted data
            outfile.write(index.to_bytes(4, "big"))
            outfile.write(len(iv).to_bytes(2, "big"))
            outfile.write(iv)
            outfile.write(len(encrypted).to_bytes(8, "big"))
            outfile.write(encrypted)

            index += 1
            chunk_count += 1

    end_time = time.time()
    log_memory("After encryption")

    return {
        "chunks": chunk_count,
        "first_chunk_size": first_chunk_size,
        "last_chunk_size": last_chunk_size,
        "encryption_time": end_time - start_time
    }


# =========================
# STREAMING DECRYPTION
# =========================

def decrypt_file_stream(encrypted_path, output_path, master_key):
    log_memory("Before decryption")
    start_time = time.time()

    with open(encrypted_path, "rb") as infile, open(output_path, "wb") as outfile:
        while True:
            index_bytes = infile.read(4)
            if not index_bytes:
                break

            index = int.from_bytes(index_bytes, "big")
            iv_len = int.from_bytes(infile.read(2), "big")
            iv = infile.read(iv_len)
            data_len = int.from_bytes(infile.read(8), "big")
            encrypted_data = infile.read(data_len)

            key = derive_chunk_key(master_key, index)
            decrypted = decrypt_chunk(encrypted_data, key, iv)
            outfile.write(decrypted)

    end_time = time.time()
    log_memory("After decryption")

    return {
        "decryption_time": end_time - start_time
    }


# =========================
# FINAL DEMO (CLIENT)
# =========================

def demo():
    input_file = "typescript.mp4"
    encrypted_file = "typescript.enc"
    decrypted_file = "typescript.dec.mp4"

    file_size_mb = os.path.getsize(input_file) / (1024 * 1024)

    print("\n========= DEMO START =========")
    print(f"Input File        : {input_file}")
    print(f"File Size         : {file_size_mb:.2f} MB")
    print(f"Chunk Size Used   : {DEFAULT_CHUNK_SIZE / (1024 * 1024)} MB\n")

    master_key = os.urandom(AES_KEY_SIZE)

    enc_metrics = encrypt_file_stream(input_file, encrypted_file, master_key)
    dec_metrics = decrypt_file_stream(encrypted_file, decrypted_file, master_key)

    print("\n--------- METRICS ---------")
    print(f"Total Chunks      : {enc_metrics['chunks']}")
    print(f"First Chunk Size  : {enc_metrics['first_chunk_size']} bytes")
    print(f"Last Chunk Size   : {enc_metrics['last_chunk_size']} bytes")
    print(f"Encryption Time   : {enc_metrics['encryption_time']:.2f} sec")
    print(f"Decryption Time   : {dec_metrics['decryption_time']:.2f} sec")

    verified = open(input_file, "rb").read() == open(decrypted_file, "rb").read()
    print("\nVerification      :", "SUCCESS ✅" if verified else "FAILED ❌")
    print("========== DEMO END ==========\n")


if __name__ == "__main__":
    demo()
