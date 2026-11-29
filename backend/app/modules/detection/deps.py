from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.deps import get_app_settings
from app.db.client import Document
from app.db.deps import get_database
from app.modules.audit.deps import get_audit_service
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.service import AlertsService, DetectionService, RulesService
from app.modules.events.repository import EventsRepository
from app.modules.events.service import EventsService


def get_rules_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> RulesService:
    return RulesService(RuleConfigRepository(database), audit)


def get_alerts_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> AlertsService:
    return AlertsService(AlertsRepository(database), EventsService(EventsRepository(database)))


def get_detection_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    rules: Annotated[RulesService, Depends(get_rules_service)],
) -> DetectionService:
    return DetectionService(settings, EventsRepository(database), AlertsRepository(database), rules)
