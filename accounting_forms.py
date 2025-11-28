"""
Модуль электронных учетных форм, связанных со схемами документооборота
"""
import os
import json
from datetime import datetime
from typing import Dict, List, Optional
from document_manager import DocumentType, DocumentStatus


class AccountingForm:
    """Базовая учетная форма"""
    
    def __init__(self, form_id: str, doc_id: str, form_type: str):
        self.form_id = form_id
        self.doc_id = doc_id
        self.form_type = form_type
        self.created_at = datetime.now().isoformat()
        self.fields = {}
        self.completed = False
    
    def set_field(self, field_name: str, value):
        """Установка значения поля формы"""
        self.fields[field_name] = value
    
    def get_field(self, field_name: str):
        """Получение значения поля формы"""
        return self.fields.get(field_name)
    
    def to_dict(self) -> Dict:
        """Преобразование в словарь"""
        return {
            'form_id': self.form_id,
            'doc_id': self.doc_id,
            'form_type': self.form_type,
            'created_at': self.created_at,
            'fields': self.fields,
            'completed': self.completed
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'AccountingForm':
        """Создание из словаря"""
        form = cls(data['form_id'], data['doc_id'], data['form_type'])
        form.created_at = data.get('created_at', datetime.now().isoformat())
        form.fields = data.get('fields', {})
        form.completed = data.get('completed', False)
        return form


class ReviewForm(AccountingForm):
    """Форма проверки документа"""
    
    def __init__(self, form_id: str, doc_id: str, reviewer_id: str):
        super().__init__(form_id, doc_id, "review")
        self.reviewer_id = reviewer_id
        self.review_date = None
        self.comment = ""
        self.decision = None  # "approve" или "reject"
    
    def set_review(self, decision: str, comment: str = ""):
        """Установка результата проверки"""
        self.decision = decision
        self.comment = comment
        self.review_date = datetime.now().isoformat()
        self.completed = True
    
    def to_dict(self) -> Dict:
        data = super().to_dict()
        data.update({
            'reviewer_id': self.reviewer_id,
            'review_date': self.review_date,
            'comment': self.comment,
            'decision': self.decision
        })
        return data
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'ReviewForm':
        form = cls(data['form_id'], data['doc_id'], data['reviewer_id'])
        form.created_at = data.get('created_at', datetime.now().isoformat())
        form.review_date = data.get('review_date')
        form.comment = data.get('comment', "")
        form.decision = data.get('decision')
        form.completed = data.get('completed', False)
        form.fields = data.get('fields', {})
        return form


class ApprovalForm(AccountingForm):
    """Форма утверждения документа"""
    
    def __init__(self, form_id: str, doc_id: str, approver_id: str):
        super().__init__(form_id, doc_id, "approval")
        self.approver_id = approver_id
        self.approval_date = None
        self.signature = None
    
    def set_approval(self, signature: str = None):
        """Установка утверждения"""
        self.signature = signature or f"approved_{self.approver_id}_{datetime.now().isoformat()}"
        self.approval_date = datetime.now().isoformat()
        self.completed = True
    
    def to_dict(self) -> Dict:
        data = super().to_dict()
        data.update({
            'approver_id': self.approver_id,
            'approval_date': self.approval_date,
            'signature': self.signature
        })
        return data
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'ApprovalForm':
        form = cls(data['form_id'], data['doc_id'], data['approver_id'])
        form.created_at = data.get('created_at', datetime.now().isoformat())
        form.approval_date = data.get('approval_date')
        form.signature = data.get('signature')
        form.completed = data.get('completed', False)
        form.fields = data.get('fields', {})
        return form


class RegistrationForm(AccountingForm):
    """Форма регистрации документа"""
    
    def __init__(self, form_id: str, doc_id: str, registrar_id: str):
        super().__init__(form_id, doc_id, "registration")
        self.registrar_id = registrar_id
        self.registration_number = None
        self.registration_date = None
    
    def set_registration(self, reg_number: str):
        """Установка регистрации"""
        self.registration_number = reg_number
        self.registration_date = datetime.now().isoformat()
        self.completed = True
    
    def to_dict(self) -> Dict:
        data = super().to_dict()
        data.update({
            'registrar_id': self.registrar_id,
            'registration_number': self.registration_number,
            'registration_date': self.registration_date
        })
        return data
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'RegistrationForm':
        form = cls(data['form_id'], data['doc_id'], data['registrar_id'])
        form.created_at = data.get('created_at', datetime.now().isoformat())
        form.registration_number = data.get('registration_number')
        form.registration_date = data.get('registration_date')
        form.completed = data.get('completed', False)
        form.fields = data.get('fields', {})
        return form


class AccountingFormManager:
    """Менеджер учетных форм"""
    
    def __init__(self, forms_dir: str = "accounting_forms"):
        self.forms_dir = forms_dir
        os.makedirs(forms_dir, exist_ok=True)
        self.forms_file = os.path.join(forms_dir, "forms.json")
        self.load_forms()
    
    def load_forms(self):
        """Загрузка форм"""
        if os.path.exists(self.forms_file):
            with open(self.forms_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.forms = {}
                for form_id, form_data in data.items():
                    form_type = form_data.get('form_type')
                    if form_type == 'review':
                        self.forms[form_id] = ReviewForm.from_dict(form_data)
                    elif form_type == 'approval':
                        self.forms[form_id] = ApprovalForm.from_dict(form_data)
                    elif form_type == 'registration':
                        self.forms[form_id] = RegistrationForm.from_dict(form_data)
                    else:
                        self.forms[form_id] = AccountingForm.from_dict(form_data)
        else:
            self.forms = {}
    
    def save_forms(self):
        """Сохранение форм"""
        data = {form_id: form.to_dict() for form_id, form in self.forms.items()}
        with open(self.forms_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    def create_review_form(self, doc_id: str, reviewer_id: str) -> ReviewForm:
        """Создание формы проверки"""
        form_id = f"REVIEW-{doc_id}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        form = ReviewForm(form_id, doc_id, reviewer_id)
        self.forms[form_id] = form
        self.save_forms()
        return form
    
    def create_approval_form(self, doc_id: str, approver_id: str) -> ApprovalForm:
        """Создание формы утверждения"""
        form_id = f"APPROVAL-{doc_id}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        form = ApprovalForm(form_id, doc_id, approver_id)
        self.forms[form_id] = form
        self.save_forms()
        return form
    
    def create_registration_form(self, doc_id: str, registrar_id: str) -> RegistrationForm:
        """Создание формы регистрации"""
        form_id = f"REG-{doc_id}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        form = RegistrationForm(form_id, doc_id, registrar_id)
        self.forms[form_id] = form
        self.save_forms()
        return form
    
    def get_forms_by_document(self, doc_id: str) -> List[AccountingForm]:
        """Получение всех форм для документа"""
        return [form for form in self.forms.values() if form.doc_id == doc_id]
    
    def get_form(self, form_id: str) -> Optional[AccountingForm]:
        """Получение формы по ID"""
        return self.forms.get(form_id)
    
    def update_form(self, form: AccountingForm):
        """Обновление формы"""
        self.forms[form.form_id] = form
        self.save_forms()
    
    def get_forms_by_type(self, form_type: str) -> List[AccountingForm]:
        """Получение форм по типу"""
        return [form for form in self.forms.values() if form.form_type == form_type]

