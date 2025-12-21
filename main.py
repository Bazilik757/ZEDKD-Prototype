import os
import json
import base64
import secrets
import hashlib
import hmac
import shutil
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Optional, Callable, Dict, Any, List

import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from tkinter import ttk


# ============================================================
# 0) ПАПКИ / ХРАНИЛИЩЕ
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STORAGE_DIR = os.path.join(BASE_DIR, "storage")

KEYS_DIR = os.path.join(STORAGE_DIR, "keys")
DOCUMENTS_DIR = os.path.join(STORAGE_DIR, "documents")
ENCRYPTED_DIR = os.path.join(STORAGE_DIR, "encrypted")
SIGNED_DIR = os.path.join(STORAGE_DIR, "signed")
DECRYPTED_DIR = os.path.join(STORAGE_DIR, "decrypted")
ARCHIVE_DIR = os.path.join(STORAGE_DIR, "archive")
FORMS_DIR = os.path.join(STORAGE_DIR, "forms")

AUDIT_LOG_PATH = os.path.join(STORAGE_DIR, "audit_log.json")
DOCS_DB_PATH = os.path.join(STORAGE_DIR, "documents_db.json")
SEQ_PATH = os.path.join(STORAGE_DIR, "sequences.json")

for d in [
    STORAGE_DIR, KEYS_DIR, DOCUMENTS_DIR, ENCRYPTED_DIR,
    SIGNED_DIR, DECRYPTED_DIR, ARCHIVE_DIR, FORMS_DIR
]:
    os.makedirs(d, exist_ok=True)


# ============================================================
# 1) УТИЛИТЫ: ХЭШ / ЛОГ / JSON / SEQ
# ============================================================

def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def safe_load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def safe_save_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=4, ensure_ascii=False)


def log_event(user, action, result, doc_id=None, extra=None):
    entry = {
        "timestamp": now_iso(),
        "user": user,
        "action": action,
        "result": result,
        "doc_id": doc_id,
        "extra": extra or {}
    }
    data = safe_load_json(AUDIT_LOG_PATH, [])
    data.append(entry)
    safe_save_json(AUDIT_LOG_PATH, data)


def calc_doc_hash_bytes(data: bytes) -> str:
    # учебный прототип: SHA-256
    return hashlib.sha256(data).hexdigest()


def calc_file_hash(path: str) -> str:
    with open(path, "rb") as f:
        return calc_doc_hash_bytes(f.read())


def next_seq(key: str) -> int:
    """
    Простая нумерация (Р-001, НКИ-0001 и т.п.)
    """
    data = safe_load_json(SEQ_PATH, {})
    val = int(data.get(key, 0)) + 1
    data[key] = val
    safe_save_json(SEQ_PATH, data)
    return val


def relpath_in_storage(abs_path: str) -> str:
    try:
        return os.path.relpath(abs_path, STORAGE_DIR)
    except Exception:
        return abs_path


# ============================================================
# 2) КЛЮЧИ / ПОДПИСЬ (упрощенная модель)
# ============================================================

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

    h = calc_doc_hash_bytes(data)
    private_key_bytes = bytes.fromhex(keys["private_key"])
    signature_raw = hashlib.sha256(bytes.fromhex(h) + private_key_bytes).hexdigest()

    sig = {
        "doc_hash": h,
        "username": username,
        "signature": signature_raw,
        "timestamp": now_iso()
    }

    out_name = os.path.basename(file_path) + ".sig.json"
    out_path = os.path.join(SIGNED_DIR, out_name)
    safe_save_json(out_path, sig)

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

    h = calc_doc_hash_bytes(data)
    if h != sig.get("doc_hash"):
        return False

    private_key_bytes = bytes.fromhex(keys["private_key"])
    expected_sig = hashlib.sha256(bytes.fromhex(h) + private_key_bytes).hexdigest()
    return expected_sig == sig.get("signature")


# ============================================================
# 3) ШИФРОВАНИЕ (XOR) + КОНТРОЛЬ ЦЕЛОСТНОСТИ (HMAC + hash)
# ============================================================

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
        "created_at": now_iso()
    }

    out_name = os.path.basename(file_path) + ".enc.json"
    out_path = os.path.join(ENCRYPTED_DIR, out_name)
    safe_save_json(out_path, packet)

    log_event(username, "encrypt", "ok", doc_id=doc_id or os.path.basename(file_path), extra={"enc_file": out_path})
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
        log_event(username, "decrypt", "fail", doc_id=doc_id or packet.get("original_name"),
                  extra={"reason": "HMAC mismatch"})
        raise ValueError("Нарушена целостность: HMAC не совпадает")

    decrypted = xor_cipher(encrypted, sym_key)

    plain_hash_expected = packet.get("plain_hash")
    plain_hash_actual = calc_doc_hash_bytes(decrypted)
    if plain_hash_expected and plain_hash_actual != plain_hash_expected:
        log_event(username, "decrypt", "fail", doc_id=doc_id or packet.get("original_name"),
                  extra={"reason": "Plain hash mismatch"})
        raise ValueError("Нарушена целостность: хэш исходного документа не совпадает")

    original_name = packet.get("original_name", "decrypted.bin")
    out_name = "decrypted_" + original_name
    out_path = os.path.join(DECRYPTED_DIR, out_name)
    with open(out_path, "wb") as f:
        f.write(decrypted)

    log_event(username, "decrypt", "ok", doc_id=doc_id or original_name, extra={"dec_file": out_path})
    return out_path


# ============================================================
# 4) ФОРМЫ УЧЕТА (из курсовой)
# ============================================================

FORMS = {
    1: {
        "title": "Форма 1. Журнал учета носителей конфиденциальной информации",
        "columns": [
            "Учетный номер и отметка конфиденциальности носителя",
            "Дата регистрации",
            "Вид носителя",
            "Тип носителя",
            "Наименование информации, наносимой на носитель",
            "Отметка о переносе информации на другой носитель",
            "Отметка об отправлении носителя",
            "Отметка о возврате носителя",
            "Отметка об уничтожении (стирании) информации",
            "Отметка об уничтожении носителя",
        ]
    },
    2: {
        "title": "Форма 2. Журнал учета изданных конфиденциальных документов",
        "columns": [
            "Учетный номер и отметка конфиденциальности носителя",
            "Дата документа",
            "Вид и заголовок документа",
            "Ф.И.О исполнителя",
            "Номера носителя и листов черновика",
            "Количество экземпляров документов",
            "Количество листов в экземпляре",
            "Подпись за получение черновика и проекта документа",
            "Подпись за возврат, дата",
            "Отметка об уничтожении черновика",
            "Отметка об уничтожении проектов/лишних экземпляров документа",
            "Куда отправлен документ",
            "Номера экземпляров",
            "Наименование, номер и дата сопроводительного документа",
            "Отметка о возврате",
            "Индекс (номер) дела, номера листов дела",
            "Номер по учету документов выделенного хранения, количество экземпляров",
        ]
    },
    3: {
        "title": "Форма 3. Журнал учета изданных конфиденциальных распорядительных документов (ПРИКАЗЫ)",
        "columns": [
            "Порядковый регистрационный номер и отметка конфиденциальности",
            "Дата",
            "Учетный номер",
            "Заголовок",
            "Количество экземпляров",
            "Количество листов в экземпляре",
            "Отметка о местонахождении",
            "Отметка о проверке наличия",
        ]
    },
    4: {
        "title": "Форма 4. Журнал учета изданных конфиденциальных протоколов",
        "columns": [
            "Порядковый регистрационный номер и отметка конфиденциальности",
            "Дата",
            "Учетный номер",
            "Заголовок",
            "Количество экземпляров",
            "Количество листов в экземпляре",
            "Отметка о местонахождении",
            "Отметка о проверке наличия",
        ]
    },
    5: {
        "title": "Форма 5. Журнал учета изданных конфиденциальных документов выделенного хранения",
        "columns": FORMS[2]["columns"] if 2 in locals().get("FORMS", {}) else []  # не используется тут, оставлено
    },
    6: {
        "title": "Форма 6. Журнал учета поступивших конфиденциальных пакетов",
        "columns": [
            "Дата поступления пакетов",
            "Откуда поступили",
            "Количество пакетов",
            "Подпись лица, доставившего пакеты",
            "Порядковые номера пакетов",
            "Номера и отметки конфиденциальности вложенных документов",
            "Номера, присвоенные поступившим документам",
            "Учетные номера документов инвентарного (выделенного) хранения",
            "Отметка о возврате ошибочно присланных документов",
            "Отметка о проверке наличия",
        ]
    },
    7: {
        "title": "Форма 7. Журнал учета поступивших конфиденциальных документов",
        "columns": [
            "Регистрационный номер и отметка конфиденциальности документа",
            "Дата поступления",
            "Вид и заголовок документа",
            "Откуда поступил",
            "Номер и дата документа организации-отправителя",
            "Количество листов основного документа",
            "Количество листов приложений",
            "Кому выдан",
            "Количество листов",
            "Подпись за получение и дата",
            "Подпись за возврат и дата",
            "Индекс (номер) дела, номера листов дела",
            "Номер по инвентарному (выделенному) учету",
            "Примечание",
        ]
    },
    9: {
        "title": "Форма 9. Журнал учета передачи конфиденциальных документов",
        "columns": [
            "Номер документа",
            "Количество листов",
            "Подпись за получение и дата",
            "Подпись за возврат и дата",
        ]
    }
}


def form_path(form_no: int) -> str:
    return os.path.join(FORMS_DIR, f"form_{form_no}.json")


def load_form_rows(form_no: int) -> List[Dict[str, Any]]:
    return safe_load_json(form_path(form_no), [])


def save_form_rows(form_no: int, rows: List[Dict[str, Any]]):
    safe_save_json(form_path(form_no), rows)


def append_form_row(form_no: int, row: dict):
    rows = load_form_rows(form_no)
    rows.append(row)
    save_form_rows(form_no, rows)


def update_form_rows(form_no: int,
                     predicate: Callable[[Dict[str, Any]], bool],
                     updater: Callable[[Dict[str, Any]], None]) -> int:
    rows = load_form_rows(form_no)
    changed = 0
    for r in rows:
        if predicate(r):
            updater(r)
            changed += 1
    if changed:
        save_form_rows(form_no, rows)
    return changed


def upsert_form_row(form_no: int,
                    predicate: Callable[[Dict[str, Any]], bool],
                    new_row: Dict[str, Any]) -> None:
    rows = load_form_rows(form_no)
    for r in rows:
        if predicate(r):
            r.update(new_row)
            save_form_rows(form_no, rows)
            return
    rows.append(new_row)
    save_form_rows(form_no, rows)


# ============================================================
# 5) БАЗА ДОКУМЕНТОВ + МАРШРУТ ПО СХЕМЕ
# ============================================================

DOC_TYPES = ["Приказ", "Инструкция", "Протокол"]

# Маршрут ближе к твоей картинке
ORDER_WORKFLOW_STEPS = [
    "Согласование: юридическая проверка",
    "Согласование: финансовая проверка",
    "Утверждение: подписание директором",
    "Утверждение: шифрование",
    "Исполнение: доведение до исполнителей",
    "Исполнение: проверка подписи",
    "В дело: архивирование",
    "ПДЭК: заседание и протокол",
    "Через 1 год: рассекретить (подготовка)",
    "Рассекретить: акт передачи в открытое делопроизводство",
]


@dataclass
class DocumentRecord:
    doc_id: str
    doc_type: str
    title: str
    author: str
    department: str
    confidentiality: str
    created_at: str
    status: str
    step_index: int
    file_name: str
    stored_path: str
    hash_value: str
    copies: str
    pages_per_copy: str
    recipients: str

    # доп. поля для автозаполнения форм
    order_reg_no: str = ""       # например Р-001
    carrier_no: str = ""         # например НКИ-0001/КОНФ.
    sig_path: str = ""
    enc_path: str = ""
    archived_path: str = ""
    pdek_protocol_path: str = ""
    declass_act_path: str = ""


def load_documents_db():
    raw = safe_load_json(DOCS_DB_PATH, [])
    docs = []
    for x in raw:
        try:
            docs.append(DocumentRecord(**x))
        except Exception:
            pass
    return docs


def save_documents_db(docs):
    safe_save_json(DOCS_DB_PATH, [asdict(d) for d in docs])


def generate_doc_id():
    suffix = secrets.token_hex(2).upper()
    return f"DOC-{datetime.now().strftime('%Y%m%d')}-{suffix}"


# ============================================================
# 6) UI: РЕДАКТОР СТРОКИ ДЛЯ ФОРМ
# ============================================================

class RowEditorDialog(tk.Toplevel):
    def __init__(self, parent, title, columns, initial=None):
        super().__init__(parent)
        self.title(title)
        self.resizable(True, True)
        self.result = None
        self.columns = columns
        self.initial = initial or {}

        self.geometry("760x520")

        container = ttk.Frame(self, padding=10)
        container.pack(fill="both", expand=True)

        canvas = tk.Canvas(container)
        scroll_y = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        frame = ttk.Frame(canvas)

        frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        canvas.create_window((0, 0), window=frame, anchor="nw")
        canvas.configure(yscrollcommand=scroll_y.set)

        canvas.pack(side="left", fill="both", expand=True)
        scroll_y.pack(side="right", fill="y")

        self.vars = {}
        for i, col in enumerate(columns):
            ttk.Label(frame, text=col).grid(row=i, column=0, sticky="w", padx=5, pady=4)
            v = tk.StringVar(value=self.initial.get(col, ""))
            self.vars[col] = v
            ent = ttk.Entry(frame, textvariable=v, width=60)
            ent.grid(row=i, column=1, sticky="we", padx=5, pady=4)

        frame.grid_columnconfigure(1, weight=1)

        btns = ttk.Frame(self, padding=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Сохранить", command=self.on_ok).pack(side="right", padx=5)
        ttk.Button(btns, text="Отмена", command=self.on_cancel).pack(side="right", padx=5)

        self.transient(parent)
        self.grab_set()
        self.wait_visibility()
        self.focus_set()

    def on_ok(self):
        self.result = {c: self.vars[c].get().strip() for c in self.columns}
        self.destroy()

    def on_cancel(self):
        self.result = None
        self.destroy()


# ============================================================
# 7) ОСНОВНОЕ ПРИЛОЖЕНИЕ
# ============================================================

class ZEDKDGApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Система ЗЭДКД компании «Альфа» — Приказы и формы учета")
        self.root.geometry("1200x760")
        self.root.minsize(980, 640)

        self.current_user = None
        self.docs = load_documents_db()
        self.current_doc_id = None

        self.status_var = tk.StringVar(value="Готово")

        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except Exception:
            pass

        self.build_ui()
        self.refresh_docs_list()
        self.refresh_forms_all()
        self.refresh_audit()

    # -------------------------
    # helpers
    # -------------------------

    def set_status(self, text: str):
        self.status_var.set(text)

    def require_user(self):
        if not self.current_user:
            messagebox.showwarning("Нет пользователя", "Сначала выберите/введите пользователя.")
            self.set_status("Операция отменена: пользователь не выбран")
            return False
        return True

    def get_doc(self) -> Optional[DocumentRecord]:
        if not self.current_doc_id:
            return None
        for d in self.docs:
            if d.doc_id == self.current_doc_id:
                return d
        return None

    def save_all(self):
        save_documents_db(self.docs)

    def ensure_integrity_before_step(self, d: DocumentRecord) -> bool:
        """
        ВАЖНО: по-хорошему, на каждом шаге проверяем, что исходный файл не изменили.
        """
        try:
            current_hash = calc_file_hash(d.stored_path)
            if current_hash != d.hash_value:
                log_event(self.current_user or "system", "integrity_block", "fail", doc_id=d.doc_id, extra={
                    "expected": d.hash_value, "actual": current_hash
                })
                messagebox.showerror(
                    "Целостность нарушена",
                    "Документ был изменён после регистрации.\n"
                    "Прохождение маршрута заблокировано.\n\n"
                    f"Ожидалось: {d.hash_value}\n"
                    f"Фактически: {current_hash}"
                )
                self.set_status("Маршрут остановлен: целостность нарушена")
                self.refresh_audit()
                return False
            return True
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            return False

    # -------------------------
    # UI layout
    # -------------------------

    def build_ui(self):
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True)

        self.tab_main = ttk.Frame(notebook, padding=10)
        notebook.add(self.tab_main, text="Приказ: маршрут")

        self.tab_forms = ttk.Frame(notebook, padding=10)
        notebook.add(self.tab_forms, text="Формы учета")

        self.tab_audit = ttk.Frame(notebook, padding=10)
        notebook.add(self.tab_audit, text="Журнал действий")

        self.build_tab_main()
        self.build_tab_forms()
        self.build_tab_audit()

        status_bar = ttk.Label(self.root, textvariable=self.status_var, anchor="w", relief="sunken")
        status_bar.pack(fill="x", side="bottom")

    def build_tab_main(self):
        top = ttk.Frame(self.tab_main)
        top.pack(fill="x")

        user_box = ttk.LabelFrame(top, text="Пользователь", padding=10)
        user_box.pack(side="left", fill="x", expand=True, padx=(0, 8))

        ttk.Label(user_box, text="Текущий пользователь:").grid(row=0, column=0, sticky="w")
        self.user_label = ttk.Label(user_box, text="(не выбран)")
        self.user_label.grid(row=0, column=1, sticky="w", padx=(6, 0))

        ttk.Button(user_box, text="Сменить пользователя", command=self.change_user).grid(
            row=1, column=0, columnspan=2, sticky="we", pady=(8, 0)
        )
        ttk.Button(user_box, text="Сгенерировать ключи", command=self.handle_generate_keys).grid(
            row=2, column=0, columnspan=2, sticky="we", pady=(5, 0)
        )
        user_box.grid_columnconfigure(1, weight=1)

        doc_box = ttk.LabelFrame(top, text="Документ (внешний файл)", padding=10)
        doc_box.pack(side="left", fill="x", expand=True)

        ttk.Button(doc_box, text="Загрузить документ и зарегистрировать", command=self.register_document_dialog).grid(
            row=0, column=0, sticky="we", pady=(0, 6)
        )
        self.loaded_file_label = ttk.Label(doc_box, text="—")
        self.loaded_file_label.grid(row=1, column=0, sticky="w")
        doc_box.grid_columnconfigure(0, weight=1)

        mid = ttk.Frame(self.tab_main)
        mid.pack(fill="both", expand=True, pady=(10, 0))

        left = ttk.LabelFrame(mid, text="Документы", padding=10)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        self.docs_tree = ttk.Treeview(left, columns=("id", "type", "title", "status"), show="headings", height=12)
        for col, w in [("id", 160), ("type", 110), ("title", 380), ("status", 260)]:
            self.docs_tree.heading(col, text=col.upper())
            self.docs_tree.column(col, width=w, anchor="w")
        self.docs_tree.pack(fill="both", expand=True)

        self.docs_tree.bind("<<TreeviewSelect>>", self.on_select_doc)

        btns = ttk.Frame(left)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Удалить документ", command=self.delete_selected_doc).pack(side="left")
        ttk.Button(btns, text="Открыть путь файла", command=self.open_doc_file).pack(side="left", padx=6)

        right = ttk.Frame(mid)
        right.pack(side="left", fill="both", expand=True)

        card = ttk.LabelFrame(right, text="Карточка документа", padding=10)
        card.pack(fill="x")

        self.card_vars = {k: tk.StringVar(value="") for k in [
            "doc_id", "doc_type", "title", "author", "department", "conf",
            "created_at", "hash", "status", "step", "order_reg_no", "carrier_no"
        ]}

        row = 0
        def add_row(label, key):
            nonlocal row
            ttk.Label(card, text=label).grid(row=row, column=0, sticky="w", padx=(0, 6), pady=2)
            ttk.Label(card, textvariable=self.card_vars[key]).grid(row=row, column=1, sticky="w", pady=2)
            row += 1

        add_row("ID:", "doc_id")
        add_row("Тип:", "doc_type")
        add_row("Заголовок:", "title")
        add_row("Автор:", "author")
        add_row("Отдел:", "department")
        add_row("Гриф/отметка конф.:", "conf")
        add_row("Дата регистрации:", "created_at")
        add_row("Хэш:", "hash")
        add_row("Статус:", "status")
        add_row("Текущий этап:", "step")
        add_row("Рег.№ приказа:", "order_reg_no")
        add_row("Носитель (Ф1):", "carrier_no")

        card.grid_columnconfigure(1, weight=1)

        wf = ttk.LabelFrame(right, text="Маршрут (по схеме) + контроль", padding=10)
        wf.pack(fill="both", expand=True, pady=(10, 0))

        self.workflow_list = tk.Listbox(wf, height=12)
        self.workflow_list.pack(fill="x")
        for s in ORDER_WORKFLOW_STEPS:
            self.workflow_list.insert("end", s)

        wf_btns = ttk.Frame(wf)
        wf_btns.pack(fill="x", pady=(10, 6))
        ttk.Button(wf_btns, text="Выполнить следующий этап", command=self.run_next_step).pack(side="left")
        ttk.Button(wf_btns, text="Пройти все оставшиеся этапы", command=self.run_all_steps).pack(side="left", padx=6)
        ttk.Button(wf_btns, text="Проверить целостность (кнопка)", command=self.check_integrity_button).pack(side="left", padx=6)

        wf_btns2 = ttk.Frame(wf)
        wf_btns2.pack(fill="x", pady=(6, 0))
        ttk.Button(wf_btns2, text="Подписать (вручную)", command=self.sign_now).pack(side="left")
        ttk.Button(wf_btns2, text="Проверить подпись (вручную)", command=self.verify_now).pack(side="left", padx=6)
        ttk.Button(wf_btns2, text="Зашифровать (вручную)", command=self.encrypt_now).pack(side="left", padx=6)
        ttk.Button(wf_btns2, text="Расшифровать (вручную)", command=self.decrypt_now).pack(side="left", padx=6)

    def build_tab_forms(self):
        self.forms_notebook = ttk.Notebook(self.tab_forms)
        self.forms_notebook.pack(fill="both", expand=True)

        self.form_views = {}

        for form_no in sorted(FORMS.keys()):
            frm = ttk.Frame(self.forms_notebook, padding=10)
            self.forms_notebook.add(frm, text=f"Форма {form_no}")
            self.build_form_tab(frm, form_no)

    def build_form_tab(self, parent, form_no: int):
        meta = FORMS[form_no]
        ttk.Label(parent, text=meta["title"], font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 6))

        columns = meta["columns"]

        wrap = ttk.Frame(parent)
        wrap.pack(fill="both", expand=True)

        tree = ttk.Treeview(wrap, columns=[f"c{i}" for i in range(len(columns))], show="headings")
        for i, col_name in enumerate(columns):
            tree.heading(f"c{i}", text=col_name)
            tree.column(f"c{i}", width=220, anchor="w")

        ysb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        xsb = ttk.Scrollbar(wrap, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")

        wrap.grid_columnconfigure(0, weight=1)
        wrap.grid_rowconfigure(0, weight=1)

        btns = ttk.Frame(parent)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Добавить строку", command=lambda: self.form_add_row(form_no)).pack(side="left")
        ttk.Button(btns, text="Редактировать", command=lambda: self.form_edit_row(form_no)).pack(side="left", padx=6)
        ttk.Button(btns, text="Удалить", command=lambda: self.form_delete_row(form_no)).pack(side="left", padx=6)
        ttk.Button(btns, text="Обновить", command=lambda: self.refresh_form(form_no)).pack(side="right")

        self.form_views[form_no] = {"tree": tree, "columns": columns}

    def build_tab_audit(self):
        top = ttk.Frame(self.tab_audit)
        top.pack(fill="x")
        ttk.Button(top, text="Обновить журнал", command=self.refresh_audit).pack(side="right")

        wrap = ttk.Frame(self.tab_audit)
        wrap.pack(fill="both", expand=True, pady=(10, 0))

        self.audit_tree = ttk.Treeview(
            wrap,
            columns=("ts", "user", "action", "result", "doc"),
            show="headings"
        )
        for col, w, name in [
            ("ts", 180, "Дата/время"),
            ("user", 150, "Пользователь"),
            ("action", 260, "Действие"),
            ("result", 110, "Результат"),
            ("doc", 220, "Документ"),
        ]:
            self.audit_tree.heading(col, text=name)
            self.audit_tree.column(col, width=w, anchor="w")

        ysb = ttk.Scrollbar(wrap, orient="vertical", command=self.audit_tree.yview)
        xsb = ttk.Scrollbar(wrap, orient="horizontal", command=self.audit_tree.xview)
        self.audit_tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)

        self.audit_tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")

        wrap.grid_columnconfigure(0, weight=1)
        wrap.grid_rowconfigure(0, weight=1)

    # -------------------------
    # Пользователь / ключи
    # -------------------------

    def change_user(self):
        username = simpledialog.askstring("Пользователь", "Введите имя пользователя:")
        if username:
            self.current_user = username.strip()
            self.user_label.config(text=self.current_user)
            self.set_status(f"Пользователь: {self.current_user}")

    def handle_generate_keys(self):
        if not self.require_user():
            return
        try:
            path = generate_keys(self.current_user)
            messagebox.showinfo("Ключи созданы", f"Файл ключей: {path}")
            self.set_status("Ключи успешно созданы")
            self.refresh_audit()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.set_status("Ошибка при генерации ключей")

    # -------------------------
    # Документы: регистрация + АВТОЗАПОЛНЕНИЕ ПО СХЕМЕ
    # -------------------------

    def register_document_dialog(self):
        if not self.require_user():
            return

        path = filedialog.askopenfilename(title="Выберите документ (файл извне)")
        if not path:
            return

        self.loaded_file_label.config(text=os.path.basename(path))

        dlg = tk.Toplevel(self.root)
        dlg.title("Форма регистрации документа")
        dlg.geometry("540x460")
        dlg.transient(self.root)
        dlg.grab_set()

        v_author = tk.StringVar(value=self.current_user)
        v_dep = tk.StringVar(value="Служба ИБ")
        v_type = tk.StringVar(value="Приказ")
        v_title = tk.StringVar(value=os.path.splitext(os.path.basename(path))[0])
        v_conf = tk.StringVar(value="КОНФ.")
        v_copies = tk.StringVar(value="2")
        v_pages = tk.StringVar(value="3")
        v_recipients = tk.StringVar(value="Петров П.П., Сидорова А.А., Иванов И.И.")

        frm = ttk.Frame(dlg, padding=12)
        frm.pack(fill="both", expand=True)

        def row(label, var, i, widget="entry"):
            ttk.Label(frm, text=label).grid(row=i, column=0, sticky="w", pady=4, padx=(0, 8))
            if widget == "combo":
                cb = ttk.Combobox(frm, textvariable=var, values=DOC_TYPES, state="readonly")
                cb.grid(row=i, column=1, sticky="we", pady=4)
            else:
                ttk.Entry(frm, textvariable=var).grid(row=i, column=1, sticky="we", pady=4)

        row("Автор:", v_author, 0)
        row("Отдел:", v_dep, 1)
        row("Тип документа:", v_type, 2, widget="combo")
        row("Заголовок:", v_title, 3)
        row("Гриф/отметка конф.:", v_conf, 4)
        row("Кол-во экземпляров:", v_copies, 5)
        row("Листов в экземпляре:", v_pages, 6)
        row("Получатели (через запятую):", v_recipients, 7)

        ttk.Label(frm, text=f"Файл: {os.path.basename(path)}", foreground="#555").grid(
            row=8, column=0, columnspan=2, sticky="w", pady=(10, 0)
        )
        frm.grid_columnconfigure(1, weight=1)

        def on_ok():
            try:
                doc_id = generate_doc_id()
                stored_name = f"{doc_id}_{os.path.basename(path)}"
                stored_path = os.path.join(DOCUMENTS_DIR, stored_name)
                shutil.copy2(path, stored_path)
                h = calc_file_hash(stored_path)

                order_reg_no = ""
                carrier_no = ""
                if v_type.get().strip() == "Приказ":
                    reg_seq = next_seq("order_reg_no")
                    order_reg_no = f"Р-{reg_seq:03d}"
                    car_seq = next_seq("carrier")
                    carrier_no = f"НКИ-{car_seq:04d}/{v_conf.get().strip()}"

                rec = DocumentRecord(
                    doc_id=doc_id,
                    doc_type=v_type.get().strip(),
                    title=v_title.get().strip(),
                    author=v_author.get().strip(),
                    department=v_dep.get().strip(),
                    confidentiality=v_conf.get().strip(),
                    created_at=now_iso(),
                    status="Зарегистрирован",
                    step_index=0,
                    file_name=os.path.basename(path),
                    stored_path=stored_path,
                    hash_value=h,
                    copies=v_copies.get().strip(),
                    pages_per_copy=v_pages.get().strip(),
                    recipients=v_recipients.get().strip(),
                    order_reg_no=order_reg_no,
                    carrier_no=carrier_no
                )

                self.docs.append(rec)
                self.save_all()

                log_event(self.current_user, "register_document", "ok", doc_id=doc_id, extra={
                    "stored_path": stored_path,
                    "hash": h,
                    "doc_type": rec.doc_type
                })

                # ВАЖНО: автозаполнение по схеме
                self.autofill_on_register(rec)

                dlg.destroy()
                self.refresh_docs_list()
                self.select_doc(doc_id)
                self.refresh_forms_all()
                self.refresh_audit()
                self.set_status(f"Документ зарегистрирован: {doc_id}")

            except Exception as e:
                messagebox.showerror("Ошибка", str(e))

        btns = ttk.Frame(frm)
        btns.grid(row=9, column=0, columnspan=2, sticky="e", pady=(16, 0))
        ttk.Button(btns, text="Зарегистрировать", command=on_ok).pack(side="right", padx=6)
        ttk.Button(btns, text="Отмена", command=dlg.destroy).pack(side="right")

    def autofill_on_register(self, rec: DocumentRecord):
        """
        ПО СХЕМЕ:
        - На старте: Форма 1 (1-7) — создаём запись носителя
        - + фиксируем документ в Ф2 (общий журнал)
        - + для приказа фиксируем в Ф3
        """
        # ---------- ФОРМА 1 (почему раньше не заполнялась):
        # раньше тут НЕ БЫЛО append_form_row(1, row1) — поэтому форма 1 пустая.
        row1 = {
            "__doc_id": rec.doc_id,
            "Учетный номер и отметка конфиденциальности носителя": rec.carrier_no or f"{rec.doc_id}/{rec.confidentiality}",
            "Дата регистрации": rec.created_at,
            "Вид носителя": "Электронный",
            "Тип носителя": "Внутреннее хранилище системы",
            "Наименование информации, наносимой на носитель": relpath_in_storage(rec.stored_path),
            "Отметка о переносе информации на другой носитель": "",
            "Отметка об отправлении носителя": f"Передан на согласование / {rec.created_at}",
            "Отметка о возврате носителя": "",
            "Отметка об уничтожении (стирании) информации": "",
            "Отметка об уничтожении носителя": "",
        }
        upsert_form_row(1, lambda r: r.get("__doc_id") == rec.doc_id, row1)

        # ---------- ФОРМА 2
        row2 = {
            "__doc_id": rec.doc_id,
            "Учетный номер и отметка конфиденциальности носителя": f"{rec.doc_id} / {rec.confidentiality}",
            "Дата документа": rec.created_at,
            "Вид и заголовок документа": f"{rec.doc_type}: {rec.title}",
            "Ф.И.О исполнителя": rec.author,
            "Номера носителя и листов черновика": rec.carrier_no or "",
            "Количество экземпляров документов": rec.copies,
            "Количество листов в экземпляре": rec.pages_per_copy,
            "Подпись за получение черновика и проекта документа": f"{rec.author} / {rec.created_at}",
            "Подпись за возврат, дата": "",
            "Отметка об уничтожении черновика": "",
            "Отметка об уничтожении проектов/лишних экземпляров документа": "",
            "Куда отправлен документ": "Юридический отдел; Финансовый отдел",
            "Номера экземпляров": "Экз.1; Экз.2",
            "Наименование, номер и дата сопроводительного документа": "",
            "Отметка о возврате": "",
            "Индекс (номер) дела, номера листов дела": "",
            "Номер по учету документов выделенного хранения, количество экземпляров": "",
        }
        upsert_form_row(2, lambda r: r.get("__doc_id") == rec.doc_id, row2)

        # ---------- ФОРМА 3 (только приказы)
        if rec.doc_type == "Приказ":
            row3 = {
                "__doc_id": rec.doc_id,
                "Порядковый регистрационный номер и отметка конфиденциальности": f"{rec.order_reg_no} / {rec.confidentiality}",
                "Дата": rec.created_at,
                "Учетный номер": rec.doc_id,
                "Заголовок": rec.title,
                "Количество экземпляров": rec.copies,
                "Количество листов в экземпляре": rec.pages_per_copy,
                "Отметка о местонахождении": "На согласовании",
                "Отметка о проверке наличия": ""
            }
            upsert_form_row(3, lambda r: r.get("__doc_id") == rec.doc_id, row3)

        log_event(self.current_user or "system", "autofill_register", "ok", doc_id=rec.doc_id)

    # -------------------------
    # Документы: список / выбор
    # -------------------------

    def refresh_docs_list(self):
        for i in self.docs_tree.get_children():
            self.docs_tree.delete(i)
        for d in self.docs:
            self.docs_tree.insert("", "end", values=(d.doc_id, d.doc_type, d.title, d.status))

    def select_doc(self, doc_id: str):
        self.current_doc_id = doc_id
        self.update_card()
        self.highlight_workflow()

    def on_select_doc(self, _evt=None):
        sel = self.docs_tree.selection()
        if not sel:
            return
        values = self.docs_tree.item(sel[0], "values")
        if not values:
            return
        self.select_doc(values[0])

    def update_card(self):
        d = self.get_doc()
        if not d:
            for v in self.card_vars.values():
                v.set("")
            return

        self.card_vars["doc_id"].set(d.doc_id)
        self.card_vars["doc_type"].set(d.doc_type)
        self.card_vars["title"].set(d.title)
        self.card_vars["author"].set(d.author)
        self.card_vars["department"].set(d.department)
        self.card_vars["conf"].set(d.confidentiality)
        self.card_vars["created_at"].set(d.created_at)
        self.card_vars["hash"].set(d.hash_value)
        self.card_vars["status"].set(d.status)

        step_text = ORDER_WORKFLOW_STEPS[d.step_index] if (d.doc_type == "Приказ" and d.step_index < len(ORDER_WORKFLOW_STEPS)) else "—"
        self.card_vars["step"].set(step_text)

        self.card_vars["order_reg_no"].set(d.order_reg_no or "—")
        self.card_vars["carrier_no"].set(d.carrier_no or "—")

    def highlight_workflow(self):
        d = self.get_doc()
        self.workflow_list.selection_clear(0, "end")
        if not d or d.doc_type != "Приказ":
            return
        if 0 <= d.step_index < len(ORDER_WORKFLOW_STEPS):
            self.workflow_list.selection_set(d.step_index)
            self.workflow_list.see(d.step_index)

    def delete_selected_doc(self):
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        if messagebox.askyesno("Удаление", f"Удалить документ {d.doc_id}?"):
            self.docs = [x for x in self.docs if x.doc_id != d.doc_id]
            self.current_doc_id = None
            self.save_all()
            log_event(self.current_user or "system", "delete_document", "ok", doc_id=d.doc_id)
            self.refresh_docs_list()
            self.update_card()
            self.refresh_audit()
            self.set_status("Документ удалён из базы")

    def open_doc_file(self):
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        messagebox.showinfo("Путь", d.stored_path)

    # -------------------------
    # Формы учета: операции
    # -------------------------

    def refresh_form(self, form_no: int):
        view = self.form_views[form_no]
        tree = view["tree"]
        columns = view["columns"]

        for i in tree.get_children():
            tree.delete(i)

        rows = load_form_rows(form_no)
        for idx, row in enumerate(rows):
            values = [row.get(col, "") for col in columns]
            tree.insert("", "end", iid=str(idx), values=values)

    def refresh_forms_all(self):
        for form_no in self.form_views:
            self.refresh_form(form_no)

    def form_add_row(self, form_no: int):
        cols = self.form_views[form_no]["columns"]
        dlg = RowEditorDialog(self.root, f"Добавить строку — форма {form_no}", cols)
        if dlg.result is not None:
            append_form_row(form_no, dlg.result)
            self.refresh_form(form_no)

    def form_edit_row(self, form_no: int):
        view = self.form_views[form_no]
        tree = view["tree"]
        cols = view["columns"]

        sel = tree.selection()
        if not sel:
            messagebox.showwarning("Выбор", "Выберите строку.")
            return

        idx = int(sel[0])
        rows = load_form_rows(form_no)
        if idx < 0 or idx >= len(rows):
            return

        dlg = RowEditorDialog(self.root, f"Редактировать — форма {form_no}", cols, initial=rows[idx])
        if dlg.result is not None:
            # сохраняем мета-поля
            for k in list(rows[idx].keys()):
                if k.startswith("__") and k not in dlg.result:
                    dlg.result[k] = rows[idx][k]
            rows[idx] = dlg.result
            save_form_rows(form_no, rows)
            self.refresh_form(form_no)

    def form_delete_row(self, form_no: int):
        view = self.form_views[form_no]
        tree = view["tree"]
        sel = tree.selection()
        if not sel:
            messagebox.showwarning("Выбор", "Выберите строку.")
            return
        idx = int(sel[0])
        rows = load_form_rows(form_no)
        if 0 <= idx < len(rows):
            rows.pop(idx)
            save_form_rows(form_no, rows)
            self.refresh_form(form_no)

    # -------------------------
    # Журнал действий
    # -------------------------

    def refresh_audit(self):
        for i in self.audit_tree.get_children():
            self.audit_tree.delete(i)

        data = safe_load_json(AUDIT_LOG_PATH, [])
        for e in data[-2000:]:
            self.audit_tree.insert(
                "",
                "end",
                values=(e.get("timestamp", ""), e.get("user", ""), e.get("action", ""),
                        e.get("result", ""), e.get("doc_id", ""))
            )

    # -------------------------
    # Целостность: кнопка
    # -------------------------

    def check_integrity_button(self):
        if not self.require_user():
            return
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        try:
            current_hash = calc_file_hash(d.stored_path)
            ok = (current_hash == d.hash_value)

            log_event(self.current_user, "integrity_check", "ok" if ok else "fail", doc_id=d.doc_id, extra={
                "expected": d.hash_value,
                "actual": current_hash
            })

            if ok:
                messagebox.showinfo("Целостность", "Целостность подтверждена: документ не изменён.")
                self.set_status("Целостность подтверждена")
            else:
                messagebox.showwarning("Целостность", "ВНИМАНИЕ: документ изменён (хэш не совпадает)!")
                self.set_status("Целостность нарушена")

            self.refresh_audit()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    # -------------------------
    # Маршрут приказа (по схеме): шаги
    # -------------------------

    def run_next_step(self):
        if not self.require_user():
            return
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        if d.doc_type != "Приказ":
            messagebox.showwarning("Тип", "Маршрут реализован только для типа «Приказ».")
            return
        if d.step_index >= len(ORDER_WORKFLOW_STEPS):
            messagebox.showinfo("Маршрут", "Все этапы уже пройдены.")
            return

        if not self.ensure_integrity_before_step(d):
            return

        self._execute_step(d, d.step_index)

        self.save_all()
        self.refresh_docs_list()
        self.update_card()
        self.highlight_workflow()
        self.refresh_forms_all()
        self.refresh_audit()

    def run_all_steps(self):
        if not self.require_user():
            return
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        if d.doc_type != "Приказ":
            messagebox.showwarning("Тип", "Автопроход реализован только для типа «Приказ».")
            return

        while d.step_index < len(ORDER_WORKFLOW_STEPS):
            if not self.ensure_integrity_before_step(d):
                return
            self._execute_step(d, d.step_index)

        self.save_all()
        self.refresh_docs_list()
        self.update_card()
        self.highlight_workflow()
        self.refresh_forms_all()
        self.refresh_audit()
        self.set_status("Автопроход завершён")

    # ---------- обновления форм “по схеме” ----------
    def _update_form3_location(self, doc_id: str, location: str):
        update_form_rows(3,
                         lambda r: r.get("__doc_id") == doc_id,
                         lambda r: r.__setitem__("Отметка о местонахождении", location))

    def _update_form1_field(self, doc_id: str, field: str, value: str):
        update_form_rows(1,
                         lambda r: r.get("__doc_id") == doc_id,
                         lambda r: r.__setitem__(field, value))

    def _update_form2_fields(self, doc_id: str, patch: Dict[str, str]):
        def upd(r):
            for k, v in patch.items():
                r[k] = v
        update_form_rows(2, lambda r: r.get("__doc_id") == doc_id, upd)

    def _fill_form9_on_distribute(self, d: DocumentRecord, recipients_list: List[str]):
        pages = d.pages_per_copy or "?"
        for rcp in recipients_list:
            row9 = {
                "__doc_id": d.doc_id,
                "__recipient": rcp,
                "Номер документа": d.doc_id,
                "Количество листов": pages,
                "Подпись за получение и дата": f"{rcp} / {now_iso()}",
                "Подпись за возврат и дата": ""
            }
            append_form_row(9, row9)

    def _fill_form9_return(self, doc_id: str):
        # Заполняем колонку 4 (по схеме: 9 4) если пусто
        def upd(r):
            if not r.get("Подпись за возврат и дата"):
                rec = r.get("__recipient", "")
                r["Подпись за возврат и дата"] = f"{rec} / {now_iso()}" if rec else now_iso()
        update_form_rows(9, lambda r: r.get("__doc_id") == doc_id, upd)

    def _execute_step(self, d: DocumentRecord, step_idx: int):
        step_name = ORDER_WORKFLOW_STEPS[step_idx]
        try:
            # 0) Согласование: юр
            if step_idx == 0:
                d.status = "Согласование: юридическая проверка (OK)"
                log_event(self.current_user, "order_legal_check", "ok", doc_id=d.doc_id)
                self._update_form3_location(d.doc_id, "Юридическая проверка")
                self._update_form1_field(d.doc_id, "Отметка об отправлении носителя", f"Юр.проверка / {now_iso()}")

            # 1) Согласование: фин
            elif step_idx == 1:
                d.status = "Согласование: финансовая проверка (OK)"
                log_event(self.current_user, "order_fin_check", "ok", doc_id=d.doc_id)
                self._update_form3_location(d.doc_id, "Финансовая проверка")
                self._update_form1_field(d.doc_id, "Отметка об отправлении носителя", f"Фин.проверка / {now_iso()}")

            # 2) Утверждение: подпись (и по схеме: Ф1 колонка 8 можно заполнить как 'возврат после согласования')
            elif step_idx == 2:
                signer = simpledialog.askstring("Подписание", "Кто подписывает (директор)?", initialvalue=self.current_user)
                if not signer:
                    raise ValueError("Подписание отменено")

                sig_path = sign_document(signer.strip(), d.stored_path, doc_id=d.doc_id)
                d.sig_path = sig_path

                d.status = f"Утвержден: подписан ({signer.strip()})"
                log_event(self.current_user, "order_director_sign", "ok", doc_id=d.doc_id, extra={"sig_path": sig_path})

                self._update_form3_location(d.doc_id, "Подписан директором")
                # “Ф1: возврат” (как в схеме: 1 8)
                self._update_form1_field(d.doc_id, "Отметка о возврате носителя", f"После согласования / {now_iso()}")

                # “Ф2: 1-7” — у нас уже есть, но можно уточнить
                self._update_form2_fields(d.doc_id, {
                    "Подпись за возврат, дата": f"{d.author} / {now_iso()}",
                })

            # 3) Утверждение: шифрование (и отметка о переносе на другой носитель)
            elif step_idx == 3:
                enc_path = encrypt_file(self.current_user, d.stored_path, doc_id=d.doc_id)
                d.enc_path = enc_path

                d.status = "Утвержден: зашифрован"
                log_event(self.current_user, "order_encrypt", "ok", doc_id=d.doc_id, extra={"enc_path": enc_path})

                self._update_form3_location(d.doc_id, "Зашифрован (готов к рассылке)")
                self._update_form1_field(
                    d.doc_id,
                    "Отметка о переносе информации на другой носитель",
                    f"Создан шифропакет: {relpath_in_storage(enc_path)} / {now_iso()}"
                )

            # 4) Исполнение: доведение (по схеме: Ф9 1-3)
            elif step_idx == 4:
                recipients = (d.recipients or "").strip()
                if not recipients:
                    recipients = simpledialog.askstring("Получатели", "Введите получателей (через запятую):", initialvalue="")
                    recipients = (recipients or "").strip()
                    d.recipients = recipients

                rec_list = [x.strip() for x in recipients.split(",") if x.strip()]
                if not rec_list:
                    rec_list = ["(не указан)"]

                # Ф9: создаём строки (1-3)
                self._fill_form9_on_distribute(d, rec_list)

                d.status = f"Исполнение: доведен до {len(rec_list)} получ."
                log_event(self.current_user, "order_distribute", "ok", doc_id=d.doc_id, extra={"recipients": rec_list})

                self._update_form3_location(d.doc_id, "Разослан исполнителям")
                self._update_form1_field(d.doc_id, "Отметка об отправлении носителя",
                                         f"Передача исполнителям: {', '.join(rec_list)} / {now_iso()}")

                self._update_form2_fields(d.doc_id, {
                    "Куда отправлен документ": ", ".join(rec_list),
                })

            # 5) Исполнение: проверка подписи
            elif step_idx == 5:
                if not d.sig_path or not os.path.exists(d.sig_path):
                    sig_path = filedialog.askopenfilename(
                        title="Выберите файл подписи",
                        filetypes=[("Подпись", "*.sig.json"), ("Все файлы", "*.*")]
                    )
                    if not sig_path:
                        raise ValueError("Файл подписи не выбран")
                    d.sig_path = sig_path

                ok = verify_signature(d.stored_path, d.sig_path)
                d.status = "Исполнение: подпись проверена (OK)" if ok else "Исполнение: подпись НЕ прошла"
                log_event(self.current_user, "order_verify_signature", "ok" if ok else "fail",
                          doc_id=d.doc_id, extra={"sig_path": d.sig_path})

                self._update_form3_location(d.doc_id, "Подпись проверена" if ok else "Проблема подписи")

            # 6) В дело: архивирование
            elif step_idx == 6:
                arch_name = f"{d.doc_id}_{os.path.basename(d.stored_path)}"
                arch_path = os.path.join(ARCHIVE_DIR, arch_name)
                shutil.copy2(d.stored_path, arch_path)
                d.archived_path = arch_path

                d.status = "В деле (архив)"
                log_event(self.current_user, "order_archive", "ok", doc_id=d.doc_id, extra={"archived_path": arch_path})

                self._update_form3_location(d.doc_id, f"Архив: {relpath_in_storage(arch_path)}")

                # Ф9: заполнить возврат (по схеме: 9 4)
                self._fill_form9_return(d.doc_id)

                # Ф2: колонка 16 “в дело”
                self._update_form2_fields(d.doc_id, {
                    "Индекс (номер) дела, номера листов дела": f"Дело {datetime.now().year}-ПР, л. 1–{d.pages_per_copy}",
                    "Отметка о возврате": f"Возврат/архив / {now_iso()}",
                })

                # Ф1: возврат носителя (логично при “в дело”)
                self._update_form1_field(d.doc_id, "Отметка о возврате носителя", f"Архивирование / {now_iso()}")

            # 7) ПДЭК: протокол
            elif step_idx == 7:
                proto_name = f"PDEK_PROTOCOL_{d.doc_id}.txt"
                proto_path = os.path.join(ARCHIVE_DIR, proto_name)
                text = (
                    "Протокол заседания ПДЭК\n"
                    f"Документ: {d.doc_id}\n"
                    f"Приказ: {d.title}\n"
                    f"Дата: {now_iso()}\n"
                    f"Решение: хранить до рассекречивания\n"
                )
                with open(proto_path, "w", encoding="utf-8") as f:
                    f.write(text)
                d.pdek_protocol_path = proto_path

                d.status = "ПДЭК: протокол сформирован"
                log_event(self.current_user, "pdek_protocol", "ok", doc_id=d.doc_id, extra={"protocol_path": proto_path})

                # Можно зафиксировать в Ф4 (как протокол)
                row4 = {
                    "__doc_id": d.doc_id,
                    "Порядковый регистрационный номер и отметка конфиденциальности": f"ПДЭК-{next_seq('pdek'):03d} / {d.confidentiality}",
                    "Дата": now_iso(),
                    "Учетный номер": d.doc_id,
                    "Заголовок": f"Протокол ПДЭК по приказу: {d.title}",
                    "Количество экземпляров": "1",
                    "Количество листов в экземпляре": "1",
                    "Отметка о местонахождении": relpath_in_storage(proto_path),
                    "Отметка о проверке наличия": ""
                }
                append_form_row(4, row4)

            # 8) “Через 1 год” — шаг-метка
            elif step_idx == 8:
                d.status = "Ожидание рассекречивания (через 1 год) — метка"
                log_event(self.current_user, "declass_wait_mark", "ok", doc_id=d.doc_id)

            # 9) Рассекретить: акт передачи
            elif step_idx == 9:
                act_name = f"ACT_DECLASS_{d.doc_id}.txt"
                act_path = os.path.join(ARCHIVE_DIR, act_name)
                content = (
                    "Акт передачи в открытое делопроизводство\n"
                    f"Документ: {d.doc_id}\n"
                    f"Тип: {d.doc_type}\n"
                    f"Заголовок: {d.title}\n"
                    f"Дата: {now_iso()}\n"
                    f"Ответственный: {self.current_user}\n"
                    f"Основание: решение ПДЭК\n"
                )
                with open(act_path, "w", encoding="utf-8") as f:
                    f.write(content)

                d.declass_act_path = act_path
                d.status = "Рассекречен (акт сформирован)"
                log_event(self.current_user, "order_declassify_act", "ok", doc_id=d.doc_id, extra={"act_path": act_path})

                self._update_form3_location(d.doc_id, "Открытое делопроизводство")
                # По схеме: “1 7” — отметка об отправлении носителя (передача в открытое делопроизводство)
                self._update_form1_field(d.doc_id, "Отметка об отправлении носителя",
                                         f"Передан в открытое делопроизводство (акт {os.path.basename(act_path)}) / {now_iso()}")
                # Логично: отметить стирание/уничтожение как пустое или по факту
                self._update_form1_field(d.doc_id, "Отметка об уничтожении (стирании) информации", "")

            d.step_index += 1
            self.set_status(f"Этап выполнен: {step_name}")

        except Exception as e:
            log_event(self.current_user, "order_step_error", "fail", doc_id=d.doc_id, extra={"step": step_name, "error": str(e)})
            messagebox.showerror("Ошибка этапа", f"{step_name}\n\n{e}")
            self.set_status("Ошибка на этапе маршрута")

    # -------------------------
    # Ручные крипто-операции
    # -------------------------

    def sign_now(self):
        if not self.require_user():
            return
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        if not self.ensure_integrity_before_step(d):
            return
        try:
            sig_path = sign_document(self.current_user, d.stored_path, doc_id=d.doc_id)
            d.sig_path = sig_path
            d.status = "Подписан (вручную)"
            self.save_all()
            log_event(self.current_user, "sign_manual", "ok", doc_id=d.doc_id, extra={"sig_path": sig_path})
            messagebox.showinfo("Подпись", f"Файл подписи:\n{sig_path}")
            self.refresh_docs_list()
            self.update_card()
            self.refresh_audit()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def verify_now(self):
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        sig_path = filedialog.askopenfilename(
            title="Выберите файл подписи",
            filetypes=[("Подпись", "*.sig.json"), ("Все файлы", "*.*")]
        )
        if not sig_path:
            return
        try:
            ok = verify_signature(d.stored_path, sig_path)
            log_event(self.current_user or "system", "verify_manual", "ok" if ok else "fail",
                      doc_id=d.doc_id, extra={"sig_path": sig_path})
            messagebox.showinfo("Проверка подписи", "Подпись действительна." if ok else "Подпись недействительна / документ изменён.")
            self.refresh_audit()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def encrypt_now(self):
        if not self.require_user():
            return
        d = self.get_doc()
        if not d:
            messagebox.showwarning("Нет документа", "Выберите документ.")
            return
        if not self.ensure_integrity_before_step(d):
            return
        try:
            enc_path = encrypt_file(self.current_user, d.stored_path, doc_id=d.doc_id)
            d.enc_path = enc_path
            d.status = "Зашифрован (вручную)"
            self.save_all()
            log_event(self.current_user, "encrypt_manual", "ok", doc_id=d.doc_id, extra={"enc_path": enc_path})
            messagebox.showinfo("Шифрование", f"Зашифрованный файл:\n{enc_path}")
            self.refresh_docs_list()
            self.update_card()
            self.refresh_audit()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def decrypt_now(self):
        if not self.require_user():
            return
        enc_path = filedialog.askopenfilename(
            title="Выберите зашифрованный файл",
            filetypes=[("Зашифрованные файлы", "*.enc.json"), ("Все файлы", "*.*")]
        )
        if not enc_path:
            return
        try:
            out_path = decrypt_file(self.current_user, enc_path, doc_id=self.current_doc_id)
            log_event(self.current_user, "decrypt_manual", "ok", doc_id=self.current_doc_id, extra={"dec_path": out_path})
            messagebox.showinfo("Расшифровка", f"Файл сохранён:\n{out_path}")
            self.refresh_audit()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))


def main():
    root = tk.Tk()
    app = ZEDKDGApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
