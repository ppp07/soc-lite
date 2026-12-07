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
from app.modules.detection.deps import get_alerts_service
from app.modules.detection.service import AlertsService
from app.modules.incidents.auto_grouping import (
    IncidentCorrelationService,
    build_correlation_service,
)
from app.modules.incidents.exclusions import CorrelationExclusions
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.repository import IncidentsRepository
from app.modules.incidents.service import IncidentsService
from app.modules.users.deps import get_users_service
from app.modules.users.service import UsersService


def get_incidents_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    alerts: Annotated[AlertsService, Depends(get_alerts_service)],
    users: Annotated[UsersService, Depends(get_users_service)],
    activity: Annotated[ActivityService, Depends(get_activity_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> IncidentsService:
    return IncidentsService(
        IncidentsRepository(database),
        IncidentLinks(database),
        alerts,
        users,
        activity,
        audit,
        CorrelationExclusions(database),
    )


def get_correlation_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    activity: Annotated[ActivityService, Depends(get_activity_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> IncidentCorrelationService:
    return build_correlation_service(settings, database, activity, audit)
