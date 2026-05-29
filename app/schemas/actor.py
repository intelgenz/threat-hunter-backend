from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import Field
from pydantic import BaseModel


class AliasDoc(BaseModel):
    id: int
    alias: str


class ReferenceDoc(BaseModel):
    section: Optional[str] = None
    title: Optional[str] = None
    kind: Optional[str] = None
    evidence: Optional[str] = None
    url: Optional[str] = None


class ActorDoc(BaseModel):
    id: int
    name: str
    status: str
    aliases: List[AliasDoc] = Field(default_factory=list)
    motivation: List[str] = Field(default_factory=list)
    source: Optional[str] = None
    type: Optional[str] = None
    operational_model: Optional[str] = None
    victims: List[str] = Field(default_factory=list)
    last_victim: Optional[str] = None
    last_victim_date: Optional[str] = None
    first_victim_date: Optional[str] = None
    top_sectors: List[str] = Field(default_factory=list)
    top_countries: List[str] = Field(default_factory=list)
    ttp_urls: List[str] = Field(default_factory=list)
    execution_chain_urls: List[str] = Field(default_factory=list)
    assessment: Optional[str] = None
    references: List[ReferenceDoc] = Field(default_factory=list)


class ActorProfileUpdate(BaseModel):
    motivation: List[str] = Field(default_factory=list)
    assessment: Optional[str] = None
    source: Optional[str] = None
    type: Optional[str] = None
    operational_model: Optional[str] = None
    victims: List[str] = Field(default_factory=list)
    last_victim: Optional[str] = None
    last_victim_date: Optional[str] = None
    first_victim_date: Optional[str] = None
    top_sectors: List[str] = Field(default_factory=list)
    top_countries: List[str] = Field(default_factory=list)
    aliases: List[str] = Field(default_factory=list)


class ActorStatusUpdate(BaseModel):
    status: str


class PendingReviewUpdate(BaseModel):
    pending_reviewed: bool


class AssessmentUpdate(BaseModel):
    assessment: str


class BulkFinalizeUpdate(BaseModel):
    actor_ids: List[int] = Field(default_factory=list)


class FinalizeResponse(BaseModel):
    processed: int
    details: Dict[str, Any]


class ExecutionReviewUpdate(BaseModel):
    review_key: str
    review_status: Optional[str] = None
    relation_is_related: Optional[bool] = None
    relation_text: Optional[str] = None
    relation_status: Optional[str] = None
    edited_title: Optional[str] = None
    edited_kind: Optional[str] = None
    edited_evidence: Optional[str] = None
    edited_url: Optional[str] = None


class TTPEditUpdate(BaseModel):
    selected_technique_ids: List[str] = Field(default_factory=list)
