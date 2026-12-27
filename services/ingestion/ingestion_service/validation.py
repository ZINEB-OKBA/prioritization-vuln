"""Contrôle Pydantic des enregistrements juste avant leur insertion."""

from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

Cvss = Annotated[float, Field(ge=0, le=10)]
Proba = Annotated[float, Field(ge=0, le=1)]
Severite = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class CveRecord(BaseModel):
    model_config = ConfigDict(extra="allow")

    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=32)
    published: datetime
    last_modified: datetime
    published_year: int = Field(ge=1999, le=2100)
    vuln_status: str = Field(max_length=32)
    description_en: str = Field(min_length=20)
    cvss3_score: Cvss | None
    cvss3_severity: Severite | None
    cvss3_vector: str | None = Field(max_length=100)
    cvss4_score: Cvss | None
    epss_score: Proba | None
    epss_percentile: Proba | None
    epss_date: date | None
    kev_date_added: date | None


_adapter = TypeAdapter(CveRecord)


def split_valid(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Sépare les enregistrements valides des rejets (« identifiant : raison »)."""
    valides, rejets = [], []
    for r in records:
        try:
            _adapter.validate_python(r)
            valides.append(r)
        except ValidationError as exc:
            e = exc.errors()[0]
            rejets.append(f"{r.get('cve_id')} : {'.'.join(map(str, e['loc']))} {e['msg']}")
    return valides, rejets
