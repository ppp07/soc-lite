from typing import Annotated

from fastapi import Depends, Request
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.deps import get_app_settings
from app.db.client import Document
from app.db.deps import get_database
from app.modules.audit.deps import get_audit_service
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository
from app.modules.events.repository import EventsRepository
from app.modules.ml.artifacts import ModelStore
from app.modules.ml.repository import MlRepository
from app.modules.ml.service import MlScoringService
from app.modules.ml.service_status import MlRuntimeState, MlService


def build_scoring_service(
    settings: Settings, database: AsyncDatabase[Document]
) -> MlScoringService:
    return MlScoringService(
        settings,
        EventsRepository(database),
        AlertsRepository(database),
        MlRepository(database),
        ModelStore(settings.ml_model_dir),
        AuditService(AuditRepository(database)),
    )


def get_ml_state(request: Request) -> MlRuntimeState:
    state: MlRuntimeState = request.app.state.ml_state
    return state


def get_scoring_service(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> MlScoringService:
    # One scorer per process so the verified model stays cached between runs.
    scorer: MlScoringService | None = getattr(request.app.state, "ml_scorer", None)
    if scorer is None:
        scorer = build_scoring_service(settings, database)
        request.app.state.ml_scorer = scorer
    return scorer


def get_ml_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
    scorer: Annotated[MlScoringService, Depends(get_scoring_service)],
    state: Annotated[MlRuntimeState, Depends(get_ml_state)],
) -> MlService:
    return MlService(
        settings, MlRepository(database), AlertsRepository(database), audit, scorer, state
    )
