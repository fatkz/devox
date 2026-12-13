"""Shared records for the public-research ingestion pipeline."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "deliverables" / "vuln_knowledge_base.db"
STATE = ROOT / ".state" / "ingest"
USER_AGENT = "HarnessResearchIngest/1.0 (public security research)"


def project_path(value: str | Path) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError(f"Output/database must remain inside the project: {path}")
    return path


@dataclass(frozen=True)
class Item:
    url: str
    title: str
    published_date: str | None = None
    language: str | None = None
    content_class: str | None = None
    origin: str = "phase2"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Document:
    url: str
    text: str
    published_date: str | None = None
    content_type: str = "text/plain"
    tech_stack: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    license_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FetchResult:
    url: str
    final_url: str
    status: int | None
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None
    body_path: str | None = None
    cached: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None and 200 <= self.status < 300

    @property
    def blocked(self) -> bool:
        return self.status in {401, 403, 429} or bool(self.error and any(
            marker in self.error for marker in ("robots", "challenge", "captcha", "login", "access_denied")
        ))

    def json(self) -> Any:
        return json.loads(self.text)


@dataclass(frozen=True)
class RepoSnapshot:
    slug: str
    path: Path
    commit: str
    license_id: str | None = None


class SourceBlocked(RuntimeError):
    """An external access policy prevents this source from progressing."""


class IngestionError(RuntimeError):
    """The input or source contract cannot be processed without inventing data."""
