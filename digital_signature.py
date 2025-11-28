"""
Модуль для электронной подписи документов
Обеспечивает защиту авторства и невозможность отказа от авторства (non-repudiation)
"""
import hashlib
import hmac
from datetime import datetime
import json


class DigitalSignature:
    """Класс для работы с электронной подписью"""
    
    def __init__(self, signature_key: bytes):
        """
        Инициализация системы подписи
        
        Args:
            signature_key: ключ для создания подписи
        """
        self.signature_key = signature_key
    
    def sign(self, data: bytes, user_id: str) -> dict:
        """
        Создание электронной подписи документа
        
        Args:
            data: данные для подписи
            user_id: идентификатор автора
            
        Returns:
            словарь с подписью и метаданными
        """
        # Вычисление хеша документа
        document_hash = hashlib.sha256(data).digest()
        
        # Создание подписи с использованием HMAC
        signature = hmac.new(
            self.signature_key,
            document_hash + user_id.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
        
        # Метаданные подписи
        signature_data = {
            'signature': signature,
            'user_id': user_id,
            'timestamp': datetime.now().isoformat(),
            'document_hash': document_hash.hex(),
            'algorithm': 'HMAC-SHA256'
        }
        
        return signature_data
    
    def verify(self, data: bytes, signature_data: dict, signature_key: bytes) -> bool:
        """
        Проверка электронной подписи
        
        Args:
            data: данные документа
            signature_data: данные подписи
            signature_key: ключ для проверки подписи
            
        Returns:
            True если подпись верна, False иначе
        """
        # Вычисление хеша документа
        document_hash = hashlib.sha256(data).digest()
        
        # Проверка хеша
        if document_hash.hex() != signature_data['document_hash']:
            return False
        
        # Проверка подписи
        expected_signature = hmac.new(
            signature_key,
            document_hash + signature_data['user_id'].encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
        
        return hmac.compare_digest(expected_signature, signature_data['signature'])
    
    def sign_file(self, file_path: str, user_id: str) -> dict:
        """Создание подписи для файла"""
        with open(file_path, 'rb') as f:
            data = f.read()
        return self.sign(data, user_id)
    
    def save_signature(self, signature_data: dict, signature_path: str):
        """Сохранение подписи в файл"""
        with open(signature_path, 'w', encoding='utf-8') as f:
            json.dump(signature_data, f, indent=2, ensure_ascii=False)
    
    def load_signature(self, signature_path: str) -> dict:
        """Загрузка подписи из файла"""
        with open(signature_path, 'r', encoding='utf-8') as f:
            return json.load(f)

