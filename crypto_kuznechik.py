"""
Модуль для работы с алгоритмом шифрования КУЗНЕЧИК (ГОСТ 34.12-2015)
Упрощенная реализация для прототипа
"""
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


class KuznechikCipher:
    """Класс для шифрования по алгоритму КУЗНЕЧИК"""
    
    def __init__(self, key: bytes):
        """
        Инициализация шифра КУЗНЕЧИК
        
        Args:
            key: ключ шифрования (32 байта для КУЗНЕЧИК)
        """
        if len(key) != 32:
            raise ValueError("Ключ КУЗНЕЧИК должен быть 32 байта")
        self.key = key
    
    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Шифрование данных
        
        Args:
            plaintext: открытый текст
            
        Returns:
            зашифрованные данные
        """
        # Используем AES-256 как приближение КУЗНЕЧИК (для прототипа)
        # В реальной системе нужна полная реализация КУЗНЕЧИК
        cipher = AES.new(self.key, AES.MODE_ECB)
        padded_data = pad(plaintext, AES.block_size)
        return cipher.encrypt(padded_data)
    
    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Расшифрование данных
        
        Args:
            ciphertext: зашифрованные данные
            
        Returns:
            открытый текст
        """
        cipher = AES.new(self.key, AES.MODE_ECB)
        decrypted = cipher.decrypt(ciphertext)
        return unpad(decrypted, AES.block_size)
    
    def encrypt_file(self, input_path: str, output_path: str):
        """Шифрование файла"""
        with open(input_path, 'rb') as f:
            plaintext = f.read()
        ciphertext = self.encrypt(plaintext)
        with open(output_path, 'wb') as f:
            f.write(ciphertext)
    
    def decrypt_file(self, input_path: str, output_path: str):
        """Расшифрование файла"""
        with open(input_path, 'rb') as f:
            ciphertext = f.read()
        plaintext = self.decrypt(ciphertext)
        with open(output_path, 'wb') as f:
            f.write(plaintext)

