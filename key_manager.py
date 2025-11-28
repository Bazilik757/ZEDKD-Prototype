"""
Подсистема генерации и управления ключами шифрования и аутентификации
"""
import os
import json
import hashlib
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from datetime import datetime


class KeyManager:
    """Класс для управления ключами"""
    
    def __init__(self, keys_dir: str = "keys"):
        """
        Инициализация менеджера ключей
        
        Args:
            keys_dir: директория для хранения ключей
        """
        self.keys_dir = keys_dir
        os.makedirs(keys_dir, exist_ok=True)
        self.keys_file = os.path.join(keys_dir, "keys.json")
        self.load_keys()
    
    def load_keys(self):
        """Загрузка ключей из файла"""
        if os.path.exists(self.keys_file):
            with open(self.keys_file, 'r', encoding='utf-8') as f:
                self.keys = json.load(f)
        else:
            self.keys = {}
    
    def save_keys(self):
        """Сохранение ключей в файл"""
        with open(self.keys_file, 'w', encoding='utf-8') as f:
            json.dump(self.keys, f, indent=2, ensure_ascii=False)
    
    def generate_magma_key(self, user_id: str) -> bytes:
        """
        Генерация ключа МАГМА для пользователя
        
        Args:
            user_id: идентификатор пользователя
            
        Returns:
            ключ шифрования МАГМА (32 байта)
        """
        key = get_random_bytes(32)
        key_hex = key.hex()
        
        if user_id not in self.keys:
            self.keys[user_id] = {}
        
        self.keys[user_id]['magma_key'] = key_hex
        self.keys[user_id]['magma_key_created'] = datetime.now().isoformat()
        self.save_keys()
        
        return key
    
    def generate_kuznechik_key(self, user_id: str) -> bytes:
        """
        Генерация ключа КУЗНЕЧИК для пользователя
        
        Args:
            user_id: идентификатор пользователя
            
        Returns:
            ключ шифрования КУЗНЕЧИК (32 байта)
        """
        key = get_random_bytes(32)
        key_hex = key.hex()
        
        if user_id not in self.keys:
            self.keys[user_id] = {}
        
        self.keys[user_id]['kuznechik_key'] = key_hex
        self.keys[user_id]['kuznechik_key_created'] = datetime.now().isoformat()
        self.save_keys()
        
        return key
    
    def generate_signature_key(self, user_id: str) -> bytes:
        """
        Генерация ключа для электронной подписи
        
        Args:
            user_id: идентификатор пользователя
            
        Returns:
            ключ подписи (32 байта)
        """
        key = get_random_bytes(32)
        key_hex = key.hex()
        
        if user_id not in self.keys:
            self.keys[user_id] = {}
        
        self.keys[user_id]['signature_key'] = key_hex
        self.keys[user_id]['signature_key_created'] = datetime.now().isoformat()
        self.save_keys()
        
        return key
    
    def get_magma_key(self, user_id: str) -> bytes:
        """Получение ключа МАГМА пользователя"""
        if user_id not in self.keys or 'magma_key' not in self.keys[user_id]:
            return self.generate_magma_key(user_id)
        return bytes.fromhex(self.keys[user_id]['magma_key'])
    
    def get_kuznechik_key(self, user_id: str) -> bytes:
        """Получение ключа КУЗНЕЧИК пользователя"""
        if user_id not in self.keys or 'kuznechik_key' not in self.keys[user_id]:
            return self.generate_kuznechik_key(user_id)
        return bytes.fromhex(self.keys[user_id]['kuznechik_key'])
    
    def get_signature_key(self, user_id: str) -> bytes:
        """Получение ключа подписи пользователя"""
        if user_id not in self.keys or 'signature_key' not in self.keys[user_id]:
            return self.generate_signature_key(user_id)
        return bytes.fromhex(self.keys[user_id]['signature_key'])
    
    def generate_all_keys(self, user_id: str):
        """Генерация всех ключей для пользователя"""
        self.generate_magma_key(user_id)
        self.generate_kuznechik_key(user_id)
        self.generate_signature_key(user_id)
    
    def get_user_keys_info(self, user_id: str) -> dict:
        """Получение информации о ключах пользователя"""
        if user_id not in self.keys:
            return {}
        return self.keys[user_id]

