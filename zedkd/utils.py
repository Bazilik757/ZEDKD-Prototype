import os
import pickle
from datetime import datetime
from typing import Any

from .paths import AUDIT_LOG_PATH, SEQ_PATH

__all__ = [
    "now_iso",
    "safe_load_data",
    "safe_save_data",
    "log_event",
    "calc_doc_hash_bytes",
    "calc_file_hash",
    "next_seq",
    "relpath_in_storage",
]


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def safe_load_data(path: str, default: Any):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "rb") as f:
            return pickle.load(f)
    except Exception:
        return default


def safe_save_data(path: str, obj: Any) -> None:
    with open(path, "wb") as f:
        pickle.dump(obj, f)


def log_event(user: str, action: str, result: str, doc_id: str | None = None, extra: dict | None = None) -> None:
    entry = {
        "timestamp": now_iso(),
        "user": user,
        "action": action,
        "result": result,
        "doc_id": doc_id,
        "extra": extra or {},
    }
    data = safe_load_data(AUDIT_LOG_PATH, [])
    data.append(entry)
    safe_save_data(AUDIT_LOG_PATH, data)


def calc_doc_hash_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def calc_file_hash(path: str) -> str:
    with open(path, "rb") as f:
        return calc_doc_hash_bytes(f.read())


def next_seq(key: str) -> int:
    data = safe_load_data(SEQ_PATH, {})
    val = int(data.get(key, 0)) + 1
    data[key] = val
    safe_save_data(SEQ_PATH, data)
    return val


def relpath_in_storage(abs_path: str) -> str:
    from .paths import STORAGE_DIR

    try:
        return os.path.relpath(abs_path, STORAGE_DIR)
    except Exception:
        return abs_path
