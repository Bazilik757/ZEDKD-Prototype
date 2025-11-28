"""
Модуль интерактивных схем прохождения учета для документов разных видов
"""
from enum import Enum
from typing import List, Dict, Tuple
from document_manager import DocumentType, DocumentStatus


class WorkflowStep:
    """Шаг в схеме документооборота"""
    
    def __init__(self, step_id: str, name: str, status: DocumentStatus, 
                 required_role: str = None, description: str = ""):
        self.step_id = step_id
        self.name = name
        self.status = status
        self.required_role = required_role
        self.description = description
        self.next_steps = []  # Список возможных следующих шагов
    
    def add_next_step(self, step_id: str):
        """Добавление следующего шага"""
        self.next_steps.append(step_id)


class WorkflowSchema:
    """Схема прохождения документооборота"""
    
    def __init__(self, doc_type: DocumentType, steps: List[WorkflowStep]):
        self.doc_type = doc_type
        self.steps = {step.step_id: step for step in steps}
        self.start_step = steps[0].step_id if steps else None
    
    def get_step(self, step_id: str) -> WorkflowStep:
        """Получение шага по ID"""
        return self.steps.get(step_id)
    
    def get_next_steps(self, current_step_id: str) -> List[str]:
        """Получение возможных следующих шагов"""
        step = self.get_step(current_step_id)
        if step:
            return step.next_steps
        return []
    
    def get_all_steps(self) -> List[WorkflowStep]:
        """Получение всех шагов схемы"""
        return list(self.steps.values())


class WorkflowSchemaManager:
    """Менеджер схем документооборота"""
    
    def __init__(self):
        self.schemas = {}
        self._init_default_schemas()
    
    def _init_default_schemas(self):
        """Инициализация схем по умолчанию для разных типов документов"""
        
        # Схема для Договора
        contract_steps = [
            WorkflowStep("draft", "Создание черновика", DocumentStatus.DRAFT, 
                        description="Автор создает черновик договора"),
            WorkflowStep("review_legal", "Проверка юридическим отделом", 
                        DocumentStatus.PENDING, required_role="legal",
                        description="Юридический отдел проверяет договор"),
            WorkflowStep("review_finance", "Проверка финансовым отделом", 
                        DocumentStatus.PENDING, required_role="finance",
                        description="Финансовый отдел проверяет договор"),
            WorkflowStep("approval", "Утверждение руководством", 
                        DocumentStatus.APPROVED, required_role="manager",
                        description="Руководство утверждает договор"),
            WorkflowStep("rejection", "Отклонение", DocumentStatus.REJECTED,
                        description="Документ отклонен"),
            WorkflowStep("archive", "Архивирование", DocumentStatus.ARCHIVED,
                        description="Документ отправлен в архив")
        ]
        
        # Настройка связей для договора
        contract_steps[0].add_next_step("review_legal")
        contract_steps[1].add_next_step("review_finance")
        contract_steps[1].add_next_step("rejection")
        contract_steps[2].add_next_step("approval")
        contract_steps[2].add_next_step("rejection")
        contract_steps[3].add_next_step("archive")
        contract_steps[4].add_next_step("draft")  # Можно вернуться к черновику
        
        self.schemas[DocumentType.CONTRACT] = WorkflowSchema(
            DocumentType.CONTRACT, contract_steps
        )
        
        # Схема для Приказа
        order_steps = [
            WorkflowStep("draft", "Создание черновика", DocumentStatus.DRAFT,
                        description="Автор создает черновик приказа"),
            WorkflowStep("review_hr", "Проверка отделом кадров", 
                        DocumentStatus.PENDING, required_role="hr",
                        description="Отдел кадров проверяет приказ"),
            WorkflowStep("approval", "Утверждение", DocumentStatus.APPROVED,
                        required_role="director",
                        description="Директор утверждает приказ"),
            WorkflowStep("rejection", "Отклонение", DocumentStatus.REJECTED,
                        description="Документ отклонен"),
            WorkflowStep("archive", "Архивирование", DocumentStatus.ARCHIVED,
                        description="Документ отправлен в архив")
        ]
        
        order_steps[0].add_next_step("review_hr")
        order_steps[1].add_next_step("approval")
        order_steps[1].add_next_step("rejection")
        order_steps[2].add_next_step("archive")
        order_steps[3].add_next_step("draft")
        
        self.schemas[DocumentType.ORDER] = WorkflowSchema(
            DocumentType.ORDER, order_steps
        )
        
        # Схема для Отчета
        report_steps = [
            WorkflowStep("draft", "Создание черновика", DocumentStatus.DRAFT,
                        description="Автор создает черновик отчета"),
            WorkflowStep("review", "Проверка руководителем", 
                        DocumentStatus.PENDING, required_role="manager",
                        description="Руководитель проверяет отчет"),
            WorkflowStep("approval", "Утверждение", DocumentStatus.APPROVED,
                        required_role="manager",
                        description="Отчет утвержден"),
            WorkflowStep("rejection", "Отклонение", DocumentStatus.REJECTED,
                        description="Документ отклонен"),
            WorkflowStep("archive", "Архивирование", DocumentStatus.ARCHIVED,
                        description="Документ отправлен в архив")
        ]
        
        report_steps[0].add_next_step("review")
        report_steps[1].add_next_step("approval")
        report_steps[1].add_next_step("rejection")
        report_steps[2].add_next_step("archive")
        report_steps[3].add_next_step("draft")
        
        self.schemas[DocumentType.REPORT] = WorkflowSchema(
            DocumentType.REPORT, report_steps
        )
        
        # Схема для Служебной записки
        memo_steps = [
            WorkflowStep("draft", "Создание черновика", DocumentStatus.DRAFT,
                        description="Автор создает черновик служебной записки"),
            WorkflowStep("review", "На рассмотрении", DocumentStatus.PENDING,
                        required_role="manager",
                        description="Служебная записка на рассмотрении"),
            WorkflowStep("approval", "Утверждение", DocumentStatus.APPROVED,
                        required_role="manager",
                        description="Служебная записка утверждена"),
            WorkflowStep("rejection", "Отклонение", DocumentStatus.REJECTED,
                        description="Документ отклонен"),
            WorkflowStep("archive", "Архивирование", DocumentStatus.ARCHIVED,
                        description="Документ отправлен в архив")
        ]
        
        memo_steps[0].add_next_step("review")
        memo_steps[1].add_next_step("approval")
        memo_steps[1].add_next_step("rejection")
        memo_steps[2].add_next_step("archive")
        memo_steps[3].add_next_step("draft")
        
        self.schemas[DocumentType.MEMO] = WorkflowSchema(
            DocumentType.MEMO, memo_steps
        )
        
        # Схема для Письма
        letter_steps = [
            WorkflowStep("draft", "Создание черновика", DocumentStatus.DRAFT,
                        description="Автор создает черновик письма"),
            WorkflowStep("review", "Проверка", DocumentStatus.PENDING,
                        required_role="secretary",
                        description="Секретарь проверяет письмо"),
            WorkflowStep("approval", "Утверждение", DocumentStatus.APPROVED,
                        required_role="manager",
                        description="Письмо утверждено"),
            WorkflowStep("rejection", "Отклонение", DocumentStatus.REJECTED,
                        description="Документ отклонен"),
            WorkflowStep("archive", "Архивирование", DocumentStatus.ARCHIVED,
                        description="Документ отправлен в архив")
        ]
        
        letter_steps[0].add_next_step("review")
        letter_steps[1].add_next_step("approval")
        letter_steps[1].add_next_step("rejection")
        letter_steps[2].add_next_step("archive")
        letter_steps[3].add_next_step("draft")
        
        self.schemas[DocumentType.LETTER] = WorkflowSchema(
            DocumentType.LETTER, letter_steps
        )
    
    def get_schema(self, doc_type: DocumentType) -> WorkflowSchema:
        """Получение схемы для типа документа"""
        return self.schemas.get(doc_type)
    
    def get_next_possible_statuses(self, doc_type: DocumentType, 
                                   current_status: DocumentStatus) -> List[DocumentStatus]:
        """Получение возможных следующих статусов"""
        schema = self.get_schema(doc_type)
        if not schema:
            return []
        
        # Находим текущий шаг по статусу
        current_step = None
        for step in schema.get_all_steps():
            if step.status == current_status:
                current_step = step
                break
        
        if not current_step:
            return []
        
        # Получаем следующие шаги
        next_steps = schema.get_next_steps(current_step.step_id)
        statuses = []
        for step_id in next_steps:
            step = schema.get_step(step_id)
            if step and step.status not in statuses:
                statuses.append(step.status)
        
        return statuses
    
    def get_schema_visualization(self, doc_type: DocumentType) -> List[Tuple[str, str, List[str]]]:
        """
        Получение данных для визуализации схемы
        Returns: список кортежей (step_id, step_name, next_step_ids)
        """
        schema = self.get_schema(doc_type)
        if not schema:
            return []
        
        visualization = []
        for step in schema.get_all_steps():
            visualization.append((step.step_id, step.name, step.next_steps))
        
        return visualization

