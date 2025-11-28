"""
Модуль управления документами и документооборотом
"""
import os
import json
import hashlib
from datetime import datetime
from typing import List, Dict
from enum import Enum


class DocumentType(Enum):
    """Типы документов"""
    CONTRACT = "Договор"
    ORDER = "Приказ"
    REPORT = "Отчет"
    MEMO = "Служебная записка"
    LETTER = "Письмо"


class DocumentStatus(Enum):
    """Статусы документов в документообороте"""
    DRAFT = "Черновик"
    PENDING = "На рассмотрении"
    APPROVED = "Утвержден"
    REJECTED = "Отклонен"
    ARCHIVED = "Архивирован"


class DocumentManager:
    """Класс для управления документами"""
    
    def __init__(self, documents_dir: str = "documents"):
        """
        Инициализация менеджера документов
        
        Args:
            documents_dir: директория для хранения документов
        """
        self.documents_dir = documents_dir
        os.makedirs(documents_dir, exist_ok=True)
        self.metadata_file = os.path.join(documents_dir, "metadata.json")
        self.load_metadata()
    
    def load_metadata(self):
        """Загрузка метаданных документов"""
        if os.path.exists(self.metadata_file):
            with open(self.metadata_file, 'r', encoding='utf-8') as f:
                self.metadata = json.load(f)
        else:
            self.metadata = {}
    
    def save_metadata(self):
        """Сохранение метаданных"""
        with open(self.metadata_file, 'w', encoding='utf-8') as f:
            json.dump(self.metadata, f, indent=2, ensure_ascii=False)
    
    def create_document(self, doc_id: str, doc_type: DocumentType, 
                       author_id: str, content: str, title: str = "") -> Dict:
        """
        Создание нового документа
        
        Args:
            doc_id: уникальный идентификатор документа
            doc_type: тип документа
            author_id: идентификатор автора
            content: содержимое документа
            title: название документа
            
        Returns:
            метаданные созданного документа
        """
        doc_metadata = {
            'doc_id': doc_id,
            'title': title or f"{doc_type.value} №{doc_id}",
            'type': doc_type.value,
            'author_id': author_id,
            'status': DocumentStatus.DRAFT.value,
            'created_at': datetime.now().isoformat(),
            'modified_at': datetime.now().isoformat(),
            'content_hash': hashlib.sha256(content.encode('utf-8')).hexdigest(),
            'workflow': [],
            'encrypted': False,
            'signed': False
        }
        
        # Сохранение документа
        doc_path = os.path.join(self.documents_dir, f"{doc_id}.txt")
        with open(doc_path, 'w', encoding='utf-8') as f:
            f.write(content)
        
        # Добавление записи в workflow
        doc_metadata['workflow'].append({
            'action': 'Создан',
            'user_id': author_id,
            'timestamp': datetime.now().isoformat(),
            'status': DocumentStatus.DRAFT.value
        })
        
        self.metadata[doc_id] = doc_metadata
        self.save_metadata()
        
        return doc_metadata
    
    def get_document(self, doc_id: str) -> str:
        """Получение содержимого документа"""
        doc_path = os.path.join(self.documents_dir, f"{doc_id}.txt")
        if os.path.exists(doc_path):
            with open(doc_path, 'r', encoding='utf-8') as f:
                return f.read()
        raise FileNotFoundError(f"Документ {doc_id} не найден")
    
    def update_document_status(self, doc_id: str, new_status: DocumentStatus, 
                              user_id: str, comment: str = ""):
        """Обновление статуса документа"""
        if doc_id not in self.metadata:
            raise ValueError(f"Документ {doc_id} не найден")
        
        doc = self.metadata[doc_id]
        doc['status'] = new_status.value
        doc['modified_at'] = datetime.now().isoformat()
        
        # Добавление записи в workflow
        doc['workflow'].append({
            'action': f'Статус изменен на "{new_status.value}"',
            'user_id': user_id,
            'timestamp': datetime.now().isoformat(),
            'status': new_status.value,
            'comment': comment
        })
        
        self.save_metadata()
    
    def get_document_metadata(self, doc_id: str) -> Dict:
        """Получение метаданных документа"""
        if doc_id not in self.metadata:
            raise ValueError(f"Документ {doc_id} не найден")
        return self.metadata[doc_id]
    
    def list_documents(self, user_id: str = None, doc_type: DocumentType = None) -> List[Dict]:
        """Список документов с фильтрацией"""
        documents = []
        for doc_id, metadata in self.metadata.items():
            if user_id and metadata['author_id'] != user_id:
                continue
            if doc_type and metadata['type'] != doc_type.value:
                continue
            documents.append(metadata)
        return documents
    
    def verify_integrity(self, doc_id: str) -> bool:
        """Проверка целостности документа"""
        if doc_id not in self.metadata:
            return False
        
        try:
            content = self.get_document(doc_id)
            current_hash = hashlib.sha256(content.encode('utf-8')).hexdigest()
            stored_hash = self.metadata[doc_id]['content_hash']
            return current_hash == stored_hash
        except:
            return False
    
    def get_workflow(self, doc_id: str) -> List[Dict]:
        """Получение истории документооборота"""
        if doc_id not in self.metadata:
            raise ValueError(f"Документ {doc_id} не найден")
        return self.metadata[doc_id]['workflow']

