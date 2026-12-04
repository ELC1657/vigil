"""Incident grouping: related detections become one story."""

from vigil.incidents.entities import Entity, entities
from vigil.incidents.grouping import (
    DEFAULT_SESSION_WINDOW,
    DEFAULT_WINDOW,
    ESCALATE_AT,
    build_incidents,
)

__all__ = [
    "DEFAULT_SESSION_WINDOW",
    "DEFAULT_WINDOW",
    "ESCALATE_AT",
    "Entity",
    "build_incidents",
    "entities",
]
