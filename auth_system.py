"""
Система аутентификации пользователей
"""
import os
import json
import hashlib
from datetime import datetime


class AuthSystem:
    """Класс для аутентификации пользователей"""
    
    def __init__(self, auth_file: str = "users.json"):
        """
        Инициализация системы аутентификации
        
        Args:
            auth_file: файл для хранения данных пользователей
        """
        self.auth_file = auth_file
        self.load_users()
    
    def load_users(self):
        """Загрузка данных пользователей"""
        if os.path.exists(self.auth_file):
            with open(self.auth_file, 'r', encoding='utf-8') as f:
                self.users = json.load(f)
        else:
            self.users = {}
            # Создание администратора по умолчанию
            self.register_user("admin", "admin123", "Администратор", "admin@example.com")
    
    def save_users(self):
        """Сохранение данных пользователей"""
        with open(self.auth_file, 'w', encoding='utf-8') as f:
            json.dump(self.users, f, indent=2, ensure_ascii=False)
    
    def hash_password(self, password: str) -> str:
        """Хеширование пароля"""
        return hashlib.sha256(password.encode('utf-8')).hexdigest()
    
    def register_user(self, user_id: str, password: str, 
                     full_name: str, email: str) -> bool:
        """
        Регистрация нового пользователя
        
        Args:
            user_id: идентификатор пользователя
            password: пароль
            full_name: полное имя
            email: электронная почта
            
        Returns:
            True если регистрация успешна
        """
        if user_id in self.users:
            return False
        
        self.users[user_id] = {
            'password_hash': self.hash_password(password),
            'full_name': full_name,
            'email': email,
            'created_at': datetime.now().isoformat(),
            'last_login': None
        }
        self.save_users()
        return True
    
    def authenticate(self, user_id: str, password: str) -> bool:
        """
        Аутентификация пользователя
        
        Args:
            user_id: идентификатор пользователя
            password: пароль
            
        Returns:
            True если аутентификация успешна
        """
        if user_id not in self.users:
            return False
        
        password_hash = self.hash_password(password)
        if self.users[user_id]['password_hash'] == password_hash:
            self.users[user_id]['last_login'] = datetime.now().isoformat()
            self.save_users()
            return True
        return False
    
    def get_user_info(self, user_id: str) -> dict:
        """Получение информации о пользователе"""
        if user_id not in self.users:
            return None
        user_info = self.users[user_id].copy()
        user_info.pop('password_hash', None)
        return user_info
    
    def user_exists(self, user_id: str) -> bool:
        """Проверка существования пользователя"""
        return user_id in self.users

