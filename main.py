"""
Главный модуль приложения ЗЭДКД
Интерфейс для управления прототипом защищенного электронного документооборота
"""
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import os
import json
from datetime import datetime

from auth_system import AuthSystem
from key_manager import KeyManager
from document_manager import DocumentManager, DocumentType, DocumentStatus
from crypto_magma import MagmaCipher
from crypto_kuznechik import KuznechikCipher
from digital_signature import DigitalSignature
from workflow_schemas import WorkflowSchemaManager
from accounting_forms import AccountingFormManager


class ZEDKDApp:
    """Главное приложение ЗЭДКД"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("ЗЭДКД - Защищенный Электронный Документооборот")
        self.root.geometry("1200x800")
        
        # Инициализация подсистем
        self.auth = AuthSystem()
        self.key_manager = KeyManager()
        self.doc_manager = DocumentManager()
        self.workflow_schema_manager = WorkflowSchemaManager()
        self.accounting_form_manager = AccountingFormManager()
        
        self.current_user = None
        self.current_doc_id = None
        
        # Создание интерфейса
        self.create_login_frame()
    
    def create_login_frame(self):
        """Создание окна входа"""
        self.clear_frame()
        
        frame = ttk.Frame(self.root, padding="20")
        frame.pack(expand=True)
        
        ttk.Label(frame, text="ЗЭДКД", font=("Arial", 24, "bold")).pack(pady=20)
        ttk.Label(frame, text="Защищенный Электронный Документооборот", 
                 font=("Arial", 12)).pack(pady=10)
        
        ttk.Label(frame, text="Идентификатор пользователя:").pack(pady=5)
        self.login_user_entry = ttk.Entry(frame, width=30)
        self.login_user_entry.pack(pady=5)
        
        ttk.Label(frame, text="Пароль:").pack(pady=5)
        self.login_pass_entry = ttk.Entry(frame, width=30, show="*")
        self.login_pass_entry.pack(pady=5)
        
        ttk.Button(frame, text="Войти", command=self.login).pack(pady=20)
        ttk.Button(frame, text="Регистрация", command=self.create_register_frame).pack(pady=5)
        
        # Подсказка для входа
        ttk.Label(frame, text="По умолчанию: admin / admin123", 
                 font=("Arial", 9), foreground="gray").pack(pady=10)
    
    def create_register_frame(self):
        """Создание окна регистрации"""
        self.clear_frame()
        
        frame = ttk.Frame(self.root, padding="20")
        frame.pack(expand=True)
        
        ttk.Label(frame, text="Регистрация нового пользователя", 
                 font=("Arial", 16, "bold")).pack(pady=20)
        
        ttk.Label(frame, text="Идентификатор пользователя:").pack(pady=5)
        self.reg_user_entry = ttk.Entry(frame, width=30)
        self.reg_user_entry.pack(pady=5)
        
        ttk.Label(frame, text="Пароль:").pack(pady=5)
        self.reg_pass_entry = ttk.Entry(frame, width=30, show="*")
        self.reg_pass_entry.pack(pady=5)
        
        ttk.Label(frame, text="Полное имя:").pack(pady=5)
        self.reg_name_entry = ttk.Entry(frame, width=30)
        self.reg_name_entry.pack(pady=5)
        
        ttk.Label(frame, text="Email:").pack(pady=5)
        self.reg_email_entry = ttk.Entry(frame, width=30)
        self.reg_email_entry.pack(pady=5)
        
        ttk.Button(frame, text="Зарегистрироваться", 
                  command=self.register).pack(pady=20)
        ttk.Button(frame, text="Назад", command=self.create_login_frame).pack(pady=5)
    
    def login(self):
        """Вход в систему"""
        user_id = self.login_user_entry.get()
        password = self.login_pass_entry.get()
        
        if not user_id or not password:
            messagebox.showerror("Ошибка", "Заполните все поля")
            return
        
        if self.auth.authenticate(user_id, password):
            self.current_user = user_id
            # Генерация ключей при первом входе
            if not self.key_manager.get_user_keys_info(user_id):
                self.key_manager.generate_all_keys(user_id)
                messagebox.showinfo("Информация", 
                                  "Ключи шифрования и аутентификации сгенерированы")
            self.create_main_frame()
        else:
            messagebox.showerror("Ошибка", "Неверный идентификатор или пароль")
    
    def register(self):
        """Регистрация пользователя"""
        user_id = self.reg_user_entry.get()
        password = self.reg_pass_entry.get()
        full_name = self.reg_name_entry.get()
        email = self.reg_email_entry.get()
        
        if not all([user_id, password, full_name, email]):
            messagebox.showerror("Ошибка", "Заполните все поля")
            return
        
        if self.auth.register_user(user_id, password, full_name, email):
            messagebox.showinfo("Успех", "Пользователь зарегистрирован")
            self.create_login_frame()
        else:
            messagebox.showerror("Ошибка", "Пользователь с таким ID уже существует")
    
    def create_main_frame(self):
        """Создание главного окна приложения"""
        self.clear_frame()
        
        # Меню
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        file_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Файл", menu=file_menu)
        file_menu.add_command(label="Выход", command=self.logout)
        
        # Панель инструментов
        toolbar = ttk.Frame(self.root)
        toolbar.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
        
        ttk.Label(toolbar, text=f"Пользователь: {self.current_user}", 
                 font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=10)
        
        # Основной контент
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Вкладка документов
        self.create_documents_tab(notebook)
        
        # Вкладка шифрования
        self.create_encryption_tab(notebook)
        
        # Вкладка ключей
        self.create_keys_tab(notebook)
        
        # Вкладка документооборота
        self.create_workflow_tab(notebook)
        
        # Вкладка схем и учетных форм
        self.create_schemas_forms_tab(notebook)
    
    def create_documents_tab(self, notebook):
        """Создание вкладки управления документами"""
        frame = ttk.Frame(notebook)
        notebook.add(frame, text="Документы")
        
        # Левая панель - список документов
        left_panel = ttk.Frame(frame)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        ttk.Label(left_panel, text="Список документов", 
                 font=("Arial", 12, "bold")).pack()
        
        # Фильтры
        filter_frame = ttk.Frame(left_panel)
        filter_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(filter_frame, text="Тип:").pack(side=tk.LEFT)
        self.doc_type_filter = ttk.Combobox(filter_frame, 
                                           values=["Все"] + [dt.value for dt in DocumentType],
                                           state="readonly", width=20)
        self.doc_type_filter.set("Все")
        self.doc_type_filter.pack(side=tk.LEFT, padx=5)
        self.doc_type_filter.bind("<<ComboboxSelected>>", self.refresh_documents_list)
        
        ttk.Button(filter_frame, text="Обновить", 
                  command=self.refresh_documents_list).pack(side=tk.LEFT, padx=5)
        
        # Список документов
        self.documents_tree = ttk.Treeview(left_panel, columns=("type", "status", "date"), 
                                          show="tree headings", height=15)
        self.documents_tree.heading("#0", text="ID / Название")
        self.documents_tree.heading("type", text="Тип")
        self.documents_tree.heading("status", text="Статус")
        self.documents_tree.heading("date", text="Дата")
        self.documents_tree.column("#0", width=200)
        self.documents_tree.column("type", width=150)
        self.documents_tree.column("status", width=150)
        self.documents_tree.column("date", width=150)
        self.documents_tree.pack(fill=tk.BOTH, expand=True, pady=5)
        self.documents_tree.bind("<<TreeviewSelect>>", self.on_document_select)
        
        # Кнопки управления документами
        doc_buttons = ttk.Frame(left_panel)
        doc_buttons.pack(fill=tk.X)
        
        ttk.Button(doc_buttons, text="Создать документ", 
                  command=self.create_new_document).pack(side=tk.LEFT, padx=2)
        ttk.Button(doc_buttons, text="Открыть", 
                  command=self.open_document).pack(side=tk.LEFT, padx=2)
        ttk.Button(doc_buttons, text="Удалить", 
                  command=self.delete_document).pack(side=tk.LEFT, padx=2)
        
        # Правая панель - просмотр/редактирование
        right_panel = ttk.Frame(frame)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        ttk.Label(right_panel, text="Просмотр документа", 
                 font=("Arial", 12, "bold")).pack()
        
        # Информация о документе
        self.doc_info_text = scrolledtext.ScrolledText(right_panel, height=10, 
                                                       state=tk.DISABLED)
        self.doc_info_text.pack(fill=tk.BOTH, expand=True, pady=5)
        
        # Содержимое документа
        ttk.Label(right_panel, text="Содержимое:").pack(anchor=tk.W)
        self.doc_content_text = scrolledtext.ScrolledText(right_panel, height=15)
        self.doc_content_text.pack(fill=tk.BOTH, expand=True, pady=5)
        
        ttk.Button(right_panel, text="Сохранить изменения", 
                  command=self.save_document).pack(pady=5)
        
        self.refresh_documents_list()
    
    def create_encryption_tab(self, notebook):
        """Создание вкладки шифрования"""
        frame = ttk.Frame(notebook)
        notebook.add(frame, text="Шифрование")
        
        # Выбор алгоритма
        algo_frame = ttk.LabelFrame(frame, text="Алгоритм шифрования", padding=10)
        algo_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.encryption_algo = tk.StringVar(value="МАГМА")
        ttk.Radiobutton(algo_frame, text="МАГМА", variable=self.encryption_algo, 
                       value="МАГМА").pack(side=tk.LEFT, padx=10)
        ttk.Radiobutton(algo_frame, text="КУЗНЕЧИК", variable=self.encryption_algo, 
                       value="КУЗНЕЧИК").pack(side=tk.LEFT, padx=10)
        
        # Операции с файлами
        file_frame = ttk.LabelFrame(frame, text="Операции с файлами", padding=10)
        file_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Button(file_frame, text="Зашифровать файл", 
                  command=self.encrypt_file).pack(side=tk.LEFT, padx=5)
        ttk.Button(file_frame, text="Расшифровать файл", 
                  command=self.decrypt_file).pack(side=tk.LEFT, padx=5)
        
        # Электронная подпись
        sign_frame = ttk.LabelFrame(frame, text="Электронная подпись", padding=10)
        sign_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Button(sign_frame, text="Подписать документ", 
                  command=self.sign_document).pack(side=tk.LEFT, padx=5)
        ttk.Button(sign_frame, text="Проверить подпись", 
                  command=self.verify_signature).pack(side=tk.LEFT, padx=5)
        
        # Проверка целостности
        integrity_frame = ttk.LabelFrame(frame, text="Проверка целостности", padding=10)
        integrity_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Button(integrity_frame, text="Проверить целостность документа", 
                  command=self.check_integrity).pack(side=tk.LEFT, padx=5)
        
        # Лог операций
        log_frame = ttk.LabelFrame(frame, text="Лог операций", padding=10)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.encryption_log = scrolledtext.ScrolledText(log_frame, height=15, 
                                                        state=tk.DISABLED)
        self.encryption_log.pack(fill=tk.BOTH, expand=True)
    
    def create_keys_tab(self, notebook):
        """Создание вкладки управления ключами"""
        frame = ttk.Frame(notebook)
        notebook.add(frame, text="Ключи")
        
        ttk.Label(frame, text="Управление ключами", 
                 font=("Arial", 12, "bold")).pack(pady=10)
        
        # Информация о ключах
        self.keys_text = scrolledtext.ScrolledText(frame, height=20, state=tk.DISABLED)
        self.keys_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Кнопки
        keys_buttons = ttk.Frame(frame)
        keys_buttons.pack(pady=5)
        
        ttk.Button(keys_buttons, text="Обновить информацию", 
                  command=self.refresh_keys_info).pack(side=tk.LEFT, padx=5)
        ttk.Button(keys_buttons, text="Перегенерировать ключи", 
                  command=self.regenerate_keys).pack(side=tk.LEFT, padx=5)
        
        self.refresh_keys_info()
    
    def create_workflow_tab(self, notebook):
        """Создание вкладки документооборота"""
        frame = ttk.Frame(notebook)
        notebook.add(frame, text="Документооборот")
        
        # Выбор документа
        select_frame = ttk.Frame(frame)
        select_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(select_frame, text="Документ:").pack(side=tk.LEFT)
        self.workflow_doc_combo = ttk.Combobox(select_frame, width=30, state="readonly")
        self.workflow_doc_combo.pack(side=tk.LEFT, padx=5)
        self.workflow_doc_combo.bind("<<ComboboxSelected>>", self.load_workflow_and_schema)
        ttk.Button(select_frame, text="Обновить список", 
                   command=self.refresh_workflow_docs).pack(side=tk.LEFT, padx=5)
        
        # Панель с двумя колонками
        main_panel = ttk.Frame(frame)
        main_panel.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Левая колонка - схема прохождения
        left_col = ttk.LabelFrame(main_panel, text="Схема прохождения документа", padding=10)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
        
        self.workflow_schema_text = scrolledtext.ScrolledText(left_col, height=20, 
                                                              state=tk.DISABLED, wrap=tk.WORD)
        self.workflow_schema_text.pack(fill=tk.BOTH, expand=True)
        
        # Правая колонка - история
        right_col = ttk.LabelFrame(main_panel, text="История документооборота", padding=10)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5)
        
        self.workflow_tree = ttk.Treeview(right_col, columns=("user", "action", "status"), 
                                         show="tree headings", height=15)
        self.workflow_tree.heading("#0", text="Дата/Время")
        self.workflow_tree.heading("user", text="Пользователь")
        self.workflow_tree.heading("action", text="Действие")
        self.workflow_tree.heading("status", text="Статус")
        self.workflow_tree.column("#0", width=150)
        self.workflow_tree.column("user", width=120)
        self.workflow_tree.column("action", width=200)
        self.workflow_tree.column("status", width=120)
        self.workflow_tree.pack(fill=tk.BOTH, expand=True)
        
        # Изменение статуса
        status_frame = ttk.LabelFrame(frame, text="Изменение статуса", padding=10)
        status_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(status_frame, text="Новый статус:").pack(side=tk.LEFT)
        self.new_status_combo = ttk.Combobox(status_frame, 
                                            values=[],
                                            state="readonly", width=20)
        self.new_status_combo.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(status_frame, text="Комментарий:").pack(side=tk.LEFT, padx=10)
        self.status_comment_entry = ttk.Entry(status_frame, width=30)
        self.status_comment_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(status_frame, text="Изменить статус", 
                  command=self.change_document_status).pack(side=tk.LEFT, padx=10)
        
        self.refresh_workflow_docs()
    
    def clear_frame(self):
        """Очистка главного фрейма"""
        for widget in self.root.winfo_children():
            widget.destroy()
    
    def refresh_documents_list(self, event=None):
        """Обновление списка документов"""
        # Очистка списка
        for item in self.documents_tree.get_children():
            self.documents_tree.delete(item)
        
        # Получение фильтра
        doc_type_filter = self.doc_type_filter.get()
        doc_type = None
        if doc_type_filter != "Все":
            for dt in DocumentType:
                if dt.value == doc_type_filter:
                    doc_type = dt
                    break
        
        # Загрузка документов
        documents = self.doc_manager.list_documents(
            user_id=self.current_user if doc_type else None,
            doc_type=doc_type
        )
        
        for doc in documents:
            self.documents_tree.insert("", tk.END, 
                                     text=f"{doc['doc_id']} - {doc['title']}",
                                     values=(doc['type'], doc['status'], 
                                            doc['created_at'][:10]))
    
    def on_document_select(self, event):
        """Обработка выбора документа"""
        selection = self.documents_tree.selection()
        if not selection:
            return
        
        item = self.documents_tree.item(selection[0])
        doc_id = item['text'].split(' - ')[0]
        self.current_doc_id = doc_id
        
        try:
            metadata = self.doc_manager.get_document_metadata(doc_id)
            content = self.doc_manager.get_document(doc_id)
            
            # Отображение метаданных
            self.doc_info_text.config(state=tk.NORMAL)
            self.doc_info_text.delete(1.0, tk.END)
            info = f"""ID: {metadata['doc_id']}
Название: {metadata['title']}
Тип: {metadata['type']}
Автор: {metadata['author_id']}
Статус: {metadata['status']}
Создан: {metadata['created_at']}
Изменен: {metadata['modified_at']}
Зашифрован: {'Да' if metadata.get('encrypted') else 'Нет'}
Подписан: {'Да' if metadata.get('signed') else 'Нет'}
"""
            self.doc_info_text.insert(1.0, info)
            self.doc_info_text.config(state=tk.DISABLED)
            
            # Отображение содержимого
            self.doc_content_text.delete(1.0, tk.END)
            self.doc_content_text.insert(1.0, content)
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def create_new_document(self):
        """Создание нового документа"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Создание документа")
        dialog.geometry("500x400")
        
        ttk.Label(dialog, text="Тип документа:").pack(pady=5)
        doc_type_combo = ttk.Combobox(dialog, 
                                     values=[dt.value for dt in DocumentType],
                                     state="readonly", width=30)
        doc_type_combo.pack(pady=5)
        doc_type_combo.set(DocumentType.MEMO.value)
        
        ttk.Label(dialog, text="Название:").pack(pady=5)
        title_entry = ttk.Entry(dialog, width=40)
        title_entry.pack(pady=5)
        
        ttk.Label(dialog, text="Содержимое:").pack(pady=5)
        content_text = scrolledtext.ScrolledText(dialog, height=10, width=50)
        content_text.pack(pady=5, padx=10, fill=tk.BOTH, expand=True)
        
        def save():
            doc_type_str = doc_type_combo.get()
            doc_type = None
            for dt in DocumentType:
                if dt.value == doc_type_str:
                    doc_type = dt
                    break
            
            title = title_entry.get()
            content = content_text.get(1.0, tk.END).strip()
            
            if not content:
                messagebox.showerror("Ошибка", "Введите содержимое документа")
                return
            
            doc_id = f"DOC-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
            self.doc_manager.create_document(doc_id, doc_type, self.current_user, 
                                           content, title)
            messagebox.showinfo("Успех", f"Документ {doc_id} создан")
            dialog.destroy()
            self.refresh_documents_list()
        
        ttk.Button(dialog, text="Создать", command=save).pack(pady=10)
    
    def open_document(self):
        """Открытие документа"""
        if not self.current_doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        self.on_document_select(None)
    
    def save_document(self):
        """Сохранение изменений документа"""
        if not self.current_doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        
        content = self.doc_content_text.get(1.0, tk.END).strip()
        if not content:
            messagebox.showerror("Ошибка", "Содержимое не может быть пустым")
            return
        
        try:
            doc_path = os.path.join(self.doc_manager.documents_dir, 
                                   f"{self.current_doc_id}.txt")
            with open(doc_path, 'w', encoding='utf-8') as f:
                f.write(content)
            
            # Обновление хеша
            import hashlib
            content_hash = hashlib.sha256(content.encode('utf-8')).hexdigest()
            metadata = self.doc_manager.get_document_metadata(self.current_doc_id)
            metadata['content_hash'] = content_hash
            metadata['modified_at'] = datetime.now().isoformat()
            self.doc_manager.save_metadata()
            
            messagebox.showinfo("Успех", "Документ сохранен")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def delete_document(self):
        """Удаление документа"""
        if not self.current_doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        
        if messagebox.askyesno("Подтверждение", 
                              f"Удалить документ {self.current_doc_id}?"):
            try:
                doc_path = os.path.join(self.doc_manager.documents_dir, 
                                       f"{self.current_doc_id}.txt")
                if os.path.exists(doc_path):
                    os.remove(doc_path)
                
                if self.current_doc_id in self.doc_manager.metadata:
                    del self.doc_manager.metadata[self.current_doc_id]
                    self.doc_manager.save_metadata()
                
                self.current_doc_id = None
                self.refresh_documents_list()
                messagebox.showinfo("Успех", "Документ удален")
            except Exception as e:
                messagebox.showerror("Ошибка", str(e))
    
    def encrypt_file(self):
        """Шифрование файла"""
        file_path = filedialog.askopenfilename(title="Выберите файл для шифрования")
        if not file_path:
            return
        
        algo = self.encryption_algo.get()
        try:
            if algo == "МАГМА":
                key = self.key_manager.get_magma_key(self.current_user)
                cipher = MagmaCipher(key)
            else:
                key = self.key_manager.get_kuznechik_key(self.current_user)
                cipher = KuznechikCipher(key)
            
            output_path = file_path + ".encrypted"
            cipher.encrypt_file(file_path, output_path)
            
            self.log_operation(f"Файл зашифрован алгоритмом {algo}: {output_path}")
            messagebox.showinfo("Успех", f"Файл зашифрован: {output_path}")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.log_operation(f"Ошибка шифрования: {str(e)}")
    
    def decrypt_file(self):
        """Расшифрование файла"""
        file_path = filedialog.askopenfilename(title="Выберите файл для расшифрования")
        if not file_path:
            return
        
        algo = self.encryption_algo.get()
        try:
            if algo == "МАГМА":
                key = self.key_manager.get_magma_key(self.current_user)
                cipher = MagmaCipher(key)
            else:
                key = self.key_manager.get_kuznechik_key(self.current_user)
                cipher = KuznechikCipher(key)
            
            output_path = file_path.replace(".encrypted", ".decrypted")
            cipher.decrypt_file(file_path, output_path)
            
            self.log_operation(f"Файл расшифрован алгоритмом {algo}: {output_path}")
            messagebox.showinfo("Успех", f"Файл расшифрован: {output_path}")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.log_operation(f"Ошибка расшифрования: {str(e)}")
    
    def sign_document(self):
        """Подписание документа"""
        if not self.current_doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        
        try:
            doc_path = os.path.join(self.doc_manager.documents_dir, 
                                   f"{self.current_doc_id}.txt")
            signature_key = self.key_manager.get_signature_key(self.current_user)
            signature = DigitalSignature(signature_key)
            
            signature_data = signature.sign_file(doc_path, self.current_user)
            
            # Сохранение подписи
            signature_path = doc_path + ".signature"
            signature.save_signature(signature_data, signature_path)
            
            # Обновление метаданных
            metadata = self.doc_manager.get_document_metadata(self.current_doc_id)
            metadata['signed'] = True
            metadata['signature_path'] = signature_path
            self.doc_manager.save_metadata()
            
            self.log_operation(f"Документ {self.current_doc_id} подписан")
            messagebox.showinfo("Успех", "Документ подписан")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.log_operation(f"Ошибка подписания: {str(e)}")
    
    def verify_signature(self):
        """Проверка подписи"""
        if not self.current_doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        
        try:
            metadata = self.doc_manager.get_document_metadata(self.current_doc_id)
            if not metadata.get('signed'):
                messagebox.showwarning("Предупреждение", "Документ не подписан")
                return
            
            doc_path = os.path.join(self.doc_manager.documents_dir, 
                                   f"{self.current_doc_id}.txt")
            signature_path = metadata.get('signature_path', doc_path + ".signature")
            
            if not os.path.exists(signature_path):
                messagebox.showerror("Ошибка", "Файл подписи не найден")
                return
            
            signature = DigitalSignature(None)
            signature_data = signature.load_signature(signature_path)
            
            author_id = signature_data['user_id']
            signature_key = self.key_manager.get_signature_key(author_id)
            signature.signature_key = signature_key
            
            with open(doc_path, 'rb') as f:
                data = f.read()
            
            is_valid = signature.verify(data, signature_data, signature_key)
            
            if is_valid:
                self.log_operation(f"Подпись документа {self.current_doc_id} проверена: ВАЛИДНА")
                messagebox.showinfo("Успех", 
                                  f"Подпись валидна. Автор: {author_id}\n"
                                  f"Дата подписания: {signature_data['timestamp']}")
            else:
                self.log_operation(f"Подпись документа {self.current_doc_id} проверена: НЕВАЛИДНА")
                messagebox.showerror("Ошибка", "Подпись невалидна или документ изменен")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.log_operation(f"Ошибка проверки подписи: {str(e)}")
    
    def check_integrity(self):
        """Проверка целостности документа"""
        if not self.current_doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        
        try:
            is_valid = self.doc_manager.verify_integrity(self.current_doc_id)
            if is_valid:
                self.log_operation(f"Целостность документа {self.current_doc_id} проверена: OK")
                messagebox.showinfo("Успех", "Целостность документа подтверждена")
            else:
                self.log_operation(f"Целостность документа {self.current_doc_id} проверена: НАРУШЕНА")
                messagebox.showerror("Ошибка", "Целостность документа нарушена!")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.log_operation(f"Ошибка проверки целостности: {str(e)}")
    
    def log_operation(self, message):
        """Логирование операции"""
        self.encryption_log.config(state=tk.NORMAL)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.encryption_log.insert(tk.END, f"[{timestamp}] {message}\n")
        self.encryption_log.see(tk.END)
        self.encryption_log.config(state=tk.DISABLED)
    
    def refresh_keys_info(self):
        """Обновление информации о ключах"""
        keys_info = self.key_manager.get_user_keys_info(self.current_user)
        
        self.keys_text.config(state=tk.NORMAL)
        self.keys_text.delete(1.0, tk.END)
        
        if keys_info:
            info = f"Ключи пользователя: {self.current_user}\n\n"
            info += f"Ключ МАГМА:\n"
            info += f"  Создан: {keys_info.get('magma_key_created', 'Неизвестно')}\n"
            info += f"  Значение: {keys_info.get('magma_key', 'Отсутствует')[:32]}...\n\n"
            
            info += f"Ключ КУЗНЕЧИК:\n"
            info += f"  Создан: {keys_info.get('kuznechik_key_created', 'Неизвестно')}\n"
            info += f"  Значение: {keys_info.get('kuznechik_key', 'Отсутствует')[:32]}...\n\n"
            
            info += f"Ключ подписи:\n"
            info += f"  Создан: {keys_info.get('signature_key_created', 'Неизвестно')}\n"
            info += f"  Значение: {keys_info.get('signature_key', 'Отсутствует')[:32]}...\n"
        else:
            info = "Ключи не сгенерированы"
        
        self.keys_text.insert(1.0, info)
        self.keys_text.config(state=tk.DISABLED)
    
    def regenerate_keys(self):
        """Перегенерация ключей"""
        if messagebox.askyesno("Подтверждение", 
                              "Перегенерировать все ключи? Старые ключи будут недоступны."):
            self.key_manager.generate_all_keys(self.current_user)
            self.refresh_keys_info()
            messagebox.showinfo("Успех", "Ключи перегенерированы")
    
    def refresh_workflow_docs(self):
        """Обновление списка документов для документооборота"""
        documents = self.doc_manager.list_documents()
        doc_ids = [doc['doc_id'] for doc in documents]
        self.workflow_doc_combo['values'] = doc_ids
        if doc_ids:
            self.workflow_doc_combo.set(doc_ids[0])
            self.load_workflow_and_schema()
    
    def load_workflow_and_schema(self, event=None):
        """Загрузка истории и схемы документооборота"""
        doc_id = self.workflow_doc_combo.get()
        if not doc_id:
            return
        
        # Загрузка истории
        for item in self.workflow_tree.get_children():
            self.workflow_tree.delete(item)
        
        try:
            metadata = self.doc_manager.get_document_metadata(doc_id)
            doc_type_str = metadata['type']
            
            # Определение типа документа
            doc_type = None
            for dt in DocumentType:
                if dt.value == doc_type_str:
                    doc_type = dt
                    break
            
            # Загрузка схемы
            if doc_type:
                schema = self.workflow_schema_manager.get_schema(doc_type)
                if schema:
                    self.workflow_schema_text.config(state=tk.NORMAL)
                    self.workflow_schema_text.delete(1.0, tk.END)
                    
                    schema_text = f"Схема прохождения: {doc_type.value}\n"
                    schema_text += "=" * 50 + "\n\n"
                    
                    visualization = self.workflow_schema_manager.get_schema_visualization(doc_type)
                    for step_id, step_name, next_steps in visualization:
                        schema_text += f"→ {step_name}\n"
                        if next_steps:
                            schema_text += "  Возможные переходы:\n"
                            for next_step_id in next_steps:
                                next_step = schema.get_step(next_step_id)
                                if next_step:
                                    schema_text += f"    → {next_step.name}\n"
                        schema_text += "\n"
                    
                    # Текущий статус
                    current_status_str = metadata['status']
                    current_status = None
                    for status in DocumentStatus:
                        if status.value == current_status_str:
                            current_status = status
                            break
                    
                    if current_status:
                        schema_text += "\n" + "=" * 50 + "\n"
                        schema_text += f"Текущий статус: {current_status.value}\n"
                        next_statuses = self.workflow_schema_manager.get_next_possible_statuses(
                            doc_type, current_status
                        )
                        if next_statuses:
                            schema_text += "Возможные следующие статусы:\n"
                            for status in next_statuses:
                                schema_text += f"  • {status.value}\n"
                        else:
                            schema_text += "Нет возможных переходов\n"
                    
                    self.workflow_schema_text.insert(1.0, schema_text)
                    self.workflow_schema_text.config(state=tk.DISABLED)
                    
                    # Обновление списка возможных статусов
                    if current_status:
                        next_statuses = self.workflow_schema_manager.get_next_possible_statuses(
                            doc_type, current_status
                        )
                        status_values = [s.value for s in next_statuses]
                        self.new_status_combo['values'] = status_values
                        if status_values:
                            self.new_status_combo.set(status_values[0])
                        else:
                            self.new_status_combo.set("")
            
            # Загрузка истории
            workflow = self.doc_manager.get_workflow(doc_id)
            for entry in workflow:
                timestamp = entry['timestamp'][:19] if len(entry['timestamp']) > 19 else entry['timestamp']
                self.workflow_tree.insert("", tk.END,
                                        text=timestamp,
                                        values=(entry['user_id'], entry['action'], 
                                               entry.get('status', '')))
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def change_document_status(self):
        """Изменение статуса документа"""
        doc_id = self.workflow_doc_combo.get()
        if not doc_id:
            messagebox.showwarning("Предупреждение", "Выберите документ")
            return
        
        new_status_str = self.new_status_combo.get()
        if not new_status_str:
            messagebox.showwarning("Предупреждение", "Выберите новый статус")
            return
        
        new_status = None
        for status in DocumentStatus:
            if status.value == new_status_str:
                new_status = status
                break
        
        comment = self.status_comment_entry.get()
        
        try:
            # Создание учетной формы при необходимости
            metadata = self.doc_manager.get_document_metadata(doc_id)
            if new_status == DocumentStatus.PENDING:
                # Создание формы проверки
                review_form = self.accounting_form_manager.create_review_form(
                    doc_id, self.current_user
                )
                review_form.set_review("pending", comment)
                self.accounting_form_manager.update_form(review_form)
            elif new_status == DocumentStatus.APPROVED:
                # Создание формы утверждения
                approval_form = self.accounting_form_manager.create_approval_form(
                    doc_id, self.current_user
                )
                approval_form.set_approval()
                self.accounting_form_manager.update_form(approval_form)
            
            self.doc_manager.update_document_status(doc_id, new_status, 
                                                   self.current_user, comment)
            self.load_workflow_and_schema()
            self.refresh_documents_list()
            messagebox.showinfo("Успех", "Статус документа изменен")
            self.status_comment_entry.delete(0, tk.END)
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def create_schemas_forms_tab(self, notebook):
        """Создание вкладки схем и учетных форм"""
        frame = ttk.Frame(notebook)
        notebook.add(frame, text="Схемы и формы")
        
        # Панель с двумя вкладками
        inner_notebook = ttk.Notebook(frame)
        inner_notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Вкладка схем
        schemas_frame = ttk.Frame(inner_notebook)
        inner_notebook.add(schemas_frame, text="Схемы прохождения")
        
        ttk.Label(schemas_frame, text="Выберите тип документа для просмотра схемы:", 
                 font=("Arial", 10, "bold")).pack(pady=10)
        
        schema_type_combo = ttk.Combobox(schemas_frame, 
                                        values=[dt.value for dt in DocumentType],
                                        state="readonly", width=30)
        schema_type_combo.pack(pady=5)
        schema_type_combo.set(DocumentType.CONTRACT.value)
        
        schema_display = scrolledtext.ScrolledText(schemas_frame, height=25, 
                                                  state=tk.DISABLED, wrap=tk.WORD)
        schema_display.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        def show_schema(event=None):
            schema_display.config(state=tk.NORMAL)
            schema_display.delete(1.0, tk.END)
            
            doc_type_str = schema_type_combo.get()
            doc_type = None
            for dt in DocumentType:
                if dt.value == doc_type_str:
                    doc_type = dt
                    break
            
            if doc_type:
                schema = self.workflow_schema_manager.get_schema(doc_type)
                if schema:
                    text = f"СХЕМА ПРОХОЖДЕНИЯ: {doc_type.value}\n"
                    text += "=" * 60 + "\n\n"
                    
                    visualization = self.workflow_schema_manager.get_schema_visualization(doc_type)
                    for step_id, step_name, next_steps in visualization:
                        text += f"┌─ {step_name}\n"
                        if next_steps:
                            text += "│\n"
                            for i, next_step_id in enumerate(next_steps):
                                next_step = schema.get_step(next_step_id)
                                if next_step:
                                    connector = "└─" if i == len(next_steps) - 1 else "├─"
                                    text += f"{connector}→ {next_step.name}\n"
                        text += "\n"
                    
                    text += "\n" + "=" * 60 + "\n"
                    text += "ОПИСАНИЕ ШАГОВ:\n\n"
                    for step in schema.get_all_steps():
                        text += f"• {step.name}\n"
                        if step.description:
                            text += f"  {step.description}\n"
                        if step.required_role:
                            text += f"  Требуемая роль: {step.required_role}\n"
                        text += f"  Статус: {step.status.value}\n\n"
                    
                    schema_display.insert(1.0, text)
            
            schema_display.config(state=tk.DISABLED)
        
        schema_type_combo.bind("<<ComboboxSelected>>", show_schema)
        show_schema()
        
        # Вкладка учетных форм
        forms_frame = ttk.Frame(inner_notebook)
        inner_notebook.add(forms_frame, text="Учетные формы")
        
        # Выбор документа
        forms_select_frame = ttk.Frame(forms_frame)
        forms_select_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(forms_select_frame, text="Документ:").pack(side=tk.LEFT)
        self.forms_doc_combo = ttk.Combobox(forms_select_frame, width=30, state="readonly")
        self.forms_doc_combo.pack(side=tk.LEFT, padx=5)
        self.forms_doc_combo.bind("<<ComboboxSelected>>", self.load_forms)
        ttk.Button(forms_select_frame, text="Обновить", 
                  command=self.refresh_forms_docs).pack(side=tk.LEFT, padx=5)
        
        # Список форм
        forms_list_frame = ttk.LabelFrame(forms_frame, text="Учетные формы документа", padding=10)
        forms_list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.forms_tree = ttk.Treeview(forms_list_frame, 
                                       columns=("type", "user", "date", "status"),
                                       show="tree headings", height=15)
        self.forms_tree.heading("#0", text="ID формы")
        self.forms_tree.heading("type", text="Тип")
        self.forms_tree.heading("user", text="Пользователь")
        self.forms_tree.heading("date", text="Дата")
        self.forms_tree.heading("status", text="Статус")
        self.forms_tree.column("#0", width=200)
        self.forms_tree.column("type", width=150)
        self.forms_tree.column("user", width=150)
        self.forms_tree.column("date", width=150)
        self.forms_tree.column("status", width=100)
        self.forms_tree.pack(fill=tk.BOTH, expand=True)
        self.forms_tree.bind("<<TreeviewSelect>>", self.on_form_select)
        
        # Детали формы
        form_details_frame = ttk.LabelFrame(forms_frame, text="Детали формы", padding=10)
        form_details_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.form_details_text = scrolledtext.ScrolledText(form_details_frame, height=8, 
                                                          state=tk.DISABLED)
        self.form_details_text.pack(fill=tk.BOTH, expand=True)
        
        self.refresh_forms_docs()
    
    def refresh_forms_docs(self):
        """Обновление списка документов для форм"""
        documents = self.doc_manager.list_documents()
        doc_ids = [doc['doc_id'] for doc in documents]
        self.forms_doc_combo['values'] = doc_ids
        if doc_ids:
            self.forms_doc_combo.set(doc_ids[0])
            self.load_forms()
    
    def load_forms(self, event=None):
        """Загрузка форм документа"""
        doc_id = self.forms_doc_combo.get()
        if not doc_id:
            return
        
        # Очистка списка
        for item in self.forms_tree.get_children():
            self.forms_tree.delete(item)
        
        try:
            forms = self.accounting_form_manager.get_forms_by_document(doc_id)
            for form in forms:
                date_str = form.created_at[:10] if form.created_at else ""
                status = "Завершена" if form.completed else "В процессе"
                
                form_type_name = {
                    "review": "Проверка",
                    "approval": "Утверждение",
                    "registration": "Регистрация"
                }.get(form.form_type, form.form_type)
                
                user_id = ""
                if form.form_type == "review":
                    user_id = form.reviewer_id
                elif form.form_type == "approval":
                    user_id = form.approver_id
                elif form.form_type == "registration":
                    user_id = form.registrar_id
                
                self.forms_tree.insert("", tk.END,
                                     text=form.form_id,
                                     values=(form_type_name, user_id, date_str, status))
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def on_form_select(self, event):
        """Обработка выбора формы"""
        selection = self.forms_tree.selection()
        if not selection:
            return
        
        item = self.forms_tree.item(selection[0])
        form_id = item['text']
        
        try:
            form = self.accounting_form_manager.get_form(form_id)
            if not form:
                return
            
            self.form_details_text.config(state=tk.NORMAL)
            self.form_details_text.delete(1.0, tk.END)
            
            details = f"ID формы: {form.form_id}\n"
            details += f"Документ: {form.doc_id}\n"
            details += f"Тип: {form.form_type}\n"
            details += f"Создана: {form.created_at}\n"
            details += f"Статус: {'Завершена' if form.completed else 'В процессе'}\n\n"
            
            if form.form_type == "review":
                details += f"Проверяющий: {form.reviewer_id}\n"
                if form.review_date:
                    details += f"Дата проверки: {form.review_date}\n"
                if form.decision:
                    details += f"Решение: {form.decision}\n"
                if form.comment:
                    details += f"Комментарий: {form.comment}\n"
            elif form.form_type == "approval":
                details += f"Утверждающий: {form.approver_id}\n"
                if form.approval_date:
                    details += f"Дата утверждения: {form.approval_date}\n"
                if form.signature:
                    details += f"Подпись: {form.signature}\n"
            elif form.form_type == "registration":
                details += f"Регистратор: {form.registrar_id}\n"
                if form.registration_number:
                    details += f"Номер регистрации: {form.registration_number}\n"
                if form.registration_date:
                    details += f"Дата регистрации: {form.registration_date}\n"
            
            self.form_details_text.insert(1.0, details)
            self.form_details_text.config(state=tk.DISABLED)
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def logout(self):
        """Выход из системы"""
        if messagebox.askyesno("Подтверждение", "Выйти из системы?"):
            self.current_user = None
            self.current_doc_id = None
            self.create_login_frame()


def main():
    """Главная функция"""
    root = tk.Tk()
    app = ZEDKDApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

