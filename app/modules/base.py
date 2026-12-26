"""Base contract for chapter vulnerability modules."""

from dataclasses import dataclass
from flask import Blueprint
from app.db import get_active_mode


@dataclass(frozen=True)
class ChapterModule:
    chapter_id: str
    title: str
    blueprint: Blueprint | None = None
    url_prefix: str = ""


def resolve_mode() -> str:
    """Return active global/header lab mode ('vulnerable' or 'secure')."""
    return get_active_mode()
