import base64
import hashlib
import hmac
import os
import secrets
from typing import Optional

from .paths import ENCRYPTED_DIR, KEYS_DIR, SIGNED_DIR
from .utils import calc_doc_hash_bytes, log_event, now_iso, safe_load_json, safe_save_json

__all__ = [
    "generate_keys",
    "load_keys",
    "sign_document",
    "verify_signature",
    "xor_cipher",
    "encrypt_file",
    "decrypt_file",
]


def generate_keys(username: str) -> str:
    private_key = secrets.token_bytes(32)
    public_key = hashlib.sha256(private_key).hexdigest()
    key_data = {
        "username": username,
        "private_key": private_key.hex(),
        "public_key": public_key,
    }
    path = os.path.join(KEYS_DIR, f"{username}.json")
    safe_save_json(path, key_data)
    log_event(username, "generate_keys", "ok", extra={"key_file": path})
    return path


def load_keys(username: str):
    path = os.path.join(KEYS_DIR, f"{username}.json")
    if not os.path.exists(path):
        raise FileNotFoundError(f"Ключи пользователя {username} не найдены")
    return safe_load_json(path, {})


def sign_document(username: str, file_path: str, doc_id: Optional[str] = None) -> str:
    keys = load_keys(username)
    if not keys or "private_key" not in keys:
        raise ValueError("Ключи пользователя не найдены/некорректны")

    with open(file_path, "rb") as f:
        data = f.read()

    doc_hash = calc_doc_hash_bytes(data)
    private_key_bytes = bytes.fromhex(keys["private_key"])
    signature_raw = hashlib.sha256(bytes.fromhex(doc_hash) + private_key_bytes).hexdigest()

    signature = {
        "doc_hash": doc_hash,
        "username": username,
        "signature": signature_raw,
        "timestamp": now_iso(),
    }

    out_name = os.path.basename(file_path) + ".sig.json"
    out_path = os.path.join(SIGNED_DIR, out_name)
    safe_save_json(out_path, signature)

    log_event(username, "sign", "ok", doc_id=doc_id or os.path.basename(file_path), extra={"sig_file": out_path})
    return out_path


def verify_signature(file_path: str, sig_path: str) -> bool:
    sig = safe_load_json(sig_path, {})
    username = sig.get("username")
    if not username:
        return False

    keys = load_keys(username)
    with open(file_path, "rb") as f:
        data = f.read()

    doc_hash = calc_doc_hash_bytes(data)
    if doc_hash != sig.get("doc_hash"):
        return False

    private_key_bytes = bytes.fromhex(keys["private_key"])
    expected_sig = hashlib.sha256(bytes.fromhex(doc_hash) + private_key_bytes).hexdigest()
    return expected_sig == sig.get("signature")


def xor_cipher(data: bytes, key: bytes) -> bytes:
    res = bytearray()
    key_len = len(key)
    for i, b in enumerate(data):
        res.append(b ^ key[i % key_len])
    return bytes(res)


def encrypt_file(username: str, file_path: str, doc_id: Optional[str] = None) -> str:
    with open(file_path, "rb") as f:
        data = f.read()

    sym_key = secrets.token_bytes(32)
    plain_hash = calc_doc_hash_bytes(data)

    encrypted = xor_cipher(data, sym_key)
    mac = hmac.new(sym_key, encrypted, hashlib.sha256).hexdigest()

    packet = {
        "sym_key": base64.b64encode(sym_key).decode("ascii"),
        "data": base64.b64encode(encrypted).decode("ascii"),
        "original_name": os.path.basename(file_path),
        "plain_hash": plain_hash,
        "hmac_sha256": mac,
        "created_at": now_iso(),
    }

    out_name = os.path.basename(file_path) + ".enc.json"
    out_path = os.path.join(ENCRYPTED_DIR, out_name)
    safe_save_json(out_path, packet)

    log_event(
        username,
        "encrypt",
        "ok",
        doc_id=doc_id or os.path.basename(file_path),
        extra={"enc_file": out_path},
    )
    return out_path


def decrypt_file(username: str, enc_path: str, doc_id: Optional[str] = None) -> str:
    packet = safe_load_json(enc_path, {})
    if not packet:
        raise ValueError("Некорректный пакет шифрования")

    sym_key = base64.b64decode(packet["sym_key"])
    encrypted = base64.b64decode(packet["data"])

    mac_expected = packet.get("hmac_sha256")
    mac_actual = hmac.new(sym_key, encrypted, hashlib.sha256).hexdigest()
    if mac_expected and mac_actual != mac_expected:
        log_event(
            username,
            "decrypt",
            "fail",
            doc_id=doc_id or packet.get("original_name"),
            extra={"reason": "HMAC mismatch"},
        )
        raise ValueError("Нарушена целостность: HMAC не совпадает")

    decrypted = xor_cipher(encrypted, sym_key)

    plain_hash_expected = packet.get("plain_hash")
    plain_hash_actual = calc_doc_hash_bytes(decrypted)
    if plain_hash_expected and plain_hash_actual != plain_hash_expected:
        log_event(
            username,
            "decrypt",
            "fail",
            doc_id=doc_id or packet.get("original_name"),
            extra={"reason": "Plain hash mismatch"},
        )
        raise ValueError("Нарушена целостность: хэш исходного документа не совпадает")

    original_name = packet.get("original_name", "decrypted.bin")
    out_name = "decrypted_" + original_name
    from .paths import DECRYPTED_DIR

    out_path = os.path.join(DECRYPTED_DIR, out_name)
    with open(out_path, "wb") as f:
        f.write(decrypted)

    log_event(username, "decrypt", "ok", doc_id=doc_id or original_name, extra={"dec_file": out_path})
    return out_path
