from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.deps import get_app_settings
from app.db.client import Document
from app.db.deps import get_database
from app.modules.activity.deps import get_activity_service
from app.modules.activity.service import ActivityService
from app.modules.audit.deps import get_audit_service
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.service import AlertsService, DetectionService, RulesService
from app.modules.detection.workflow import AlertWorkflowService
from app.modules.events.repository import EventsRepository
from app.modules.events.service import EventsService
from app.modules.geoip import shared_resolver
from app.modules.incidents.links import IncidentLinks
from app.modules.users.deps import get_users_service
from app.modules.users.service import UsersService


def get_rules_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> RulesService:
    return RulesService(RuleConfigRepository(database), audit)


def get_alerts_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> AlertsService:
    return AlertsService(
        AlertsRepository(database),
        EventsService(EventsRepository(database)),
        IncidentLinks(database),
    )


def get_alert_workflow_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    reader: Annotated[AlertsService, Depends(get_alerts_service)],
    users: Annotated[UsersService, Depends(get_users_service)],
    activity: Annotated[ActivityService, Depends(get_activity_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> AlertWorkflowService:
    return AlertWorkflowService(AlertsRepository(database), reader, users, activity, audit)


def get_detection_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    rules: Annotated[RulesService, Depends(get_rules_service)],
) -> DetectionService:
    return DetectionService(
        settings,
        EventsRepository(database),
        AlertsRepository(database),
        rules,
        shared_resolver(settings.geoip_db_path),
    )
