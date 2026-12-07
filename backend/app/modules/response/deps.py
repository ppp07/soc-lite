from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.deps import get_app_settings
from app.db.client import Document
from app.db.deps import get_database
from app.modules.activity.deps import get_activity_service
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.service import ActivityService
from app.modules.audit.deps import get_audit_service
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.deps import get_alerts_service
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.service import AlertsService
from app.modules.events.repository import EventsRepository
from app.modules.events.service import EventsService
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.repository import IncidentsRepository
from app.modules.response.repository import ExecutionsRepository, PlaybooksRepository
from app.modules.response.service import ResponseService


def build_response_service(
    settings: Settings,
    database: AsyncDatabase[Document],
    alerts: AlertsService,
    activity: ActivityService,
    audit: AuditService,
) -> ResponseService:
    return ResponseService(
        settings,
        PlaybooksRepository(database),
        ExecutionsRepository(database),
        IncidentsRepository(database),
        IncidentLinks(database),
        alerts,
        activity,
        audit,
    )


def get_response_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    alerts: Annotated[AlertsService, Depends(get_alerts_service)],
    activity: Annotated[ActivityService, Depends(get_activity_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> ResponseService:
    return build_response_service(settings, database, alerts, activity, audit)


def build_standalone_response_service(
    settings: Settings, database: AsyncDatabase[Document]
) -> ResponseService:
    """For startup recovery and the CLI, outside a request."""
    return build_response_service(
        settings,
        database,
        AlertsService(
            AlertsRepository(database),
            EventsService(EventsRepository(database)),
            IncidentLinks(database),
        ),
        ActivityService(ActivityRepository(database)),
        AuditService(AuditRepository(database)),
    )
