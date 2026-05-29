from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional

from app.db.mongo import (
    STATUS_PENDING,
    STATUS_THREAT_ACTOR,
    STATUS_NOT_THREAT,
    VALID_STATUSES,
    col,
)
from app.services.auth_service import UserContext
from app.services.attack_matrix_service import get_actor_ttp_state

EXECUTION_SECTION_NAME = "Execution Paths and URLs"


def _can_access_actor(actor: Dict[str, Any], current_user: UserContext | None) -> bool:
    if current_user is None or current_user.is_admin:
        return True
    owner_id = actor.get("assigned_to_user_id")
    return owner_id is not None and int(owner_id) == int(current_user.id)


def get_all_actors_flat(
    search: str = "",
    current_user: UserContext | None = None,
    assignment_filter: str = "all",
) -> List[Dict[str, Any]]:
    q = (search or "").strip()
    mongo_filter: Dict[str, Any] = {}
    if q:
        mongo_filter["$or"] = [
            {"name": {"$regex": q, "$options": "i"}},
            {"aliases.alias": {"$regex": q, "$options": "i"}},
            {"source": {"$regex": q, "$options": "i"}},
            {"type": {"$regex": q, "$options": "i"}},
        ]
    if current_user is not None and not current_user.is_admin:
        mongo_filter["assigned_to_user_id"] = current_user.id
    elif assignment_filter == "unassigned":
        mongo_filter["$or"] = [
            {"assigned_to_user_id": {"$exists": False}},
            {"assigned_to_user_id": None},
        ]
    elif assignment_filter == "assigned":
        mongo_filter["assigned_to_user_id"] = {"$exists": True, "$ne": None}

    rows = []
    for e in col().find(mongo_filter, {"_id": 0}):
        rows.append(
            {
                "id": e["id"],
                "name": e["name"],
                "status": e.get("status", STATUS_PENDING),
                "source": e.get("source"),
                "type": e.get("type"),
                "alias_count": len(e.get("aliases", [])),
                "aliases": [a.get("alias") for a in e.get("aliases", []) if str(a.get("alias") or "").strip()],
                "pending_reviewed": bool(e.get("pending_reviewed")),
                "assessment": e.get("assessment"),
                "assigned_to_user_id": e.get("assigned_to_user_id"),
            }
        )
    return rows


def get_actor_by_id(actor_id: int, current_user: UserContext | None = None) -> Optional[Dict[str, Any]]:
    actor = col().find_one({"id": actor_id}, {"_id": 0})
    if not actor or not _can_access_actor(actor, current_user):
        return None
    refs = actor.get("references") or []
    actor["references"] = [
        _merge_execution_review(ref) if str(ref.get("section") or "").strip() == EXECUTION_SECTION_NAME else ref
        for ref in refs
    ]
    return actor


def get_actor_aliases(actor_id: int, current_user: UserContext | None = None) -> List[Dict[str, Any]]:
    e = col().find_one({"id": actor_id}, {"_id": 0, "aliases": 1, "assigned_to_user_id": 1})
    if not e or not _can_access_actor(e, current_user):
        return []
    return [{"id": a["id"], "actor_id": actor_id, "alias": a["alias"]} for a in e.get("aliases", [])]


def update_actor_profile(actor_id: int, data: dict, current_user: UserContext | None = None) -> bool:
    e = col().find_one({"id": actor_id}, {"_id": 0, "name": 1, "assigned_to_user_id": 1})
    if not e or not _can_access_actor(e, current_user):
        return False

    primary_name = str(e.get("name") or "").strip()
    aliases = _to_list(data.get("aliases"))
    aliases = [a for a in aliases if _norm(a) != _norm(primary_name)]
    alias_docs = [{"id": i + 1, "alias": alias} for i, alias in enumerate(aliases)]

    updates = {
        "motivation": _to_list(data.get("motivation")),
        "assessment": _clean_text(data.get("assessment")),
        "source": _clean_text(data.get("source")),
        "type": _clean_text(data.get("type")),
        "operational_model": _clean_text(data.get("operational_model")),
        "victims": _to_list(data.get("victims")),
        "last_victim": _clean_text(data.get("last_victim")),
        "last_victim_date": _clean_text(data.get("last_victim_date")),
        "first_victim_date": _clean_text(data.get("first_victim_date")),
        "top_sectors": _to_list(data.get("top_sectors")),
        "top_countries": _to_list(data.get("top_countries")),
        "aliases": alias_docs,
    }
    col().update_one({"id": actor_id}, {"$set": updates})
    return True


def set_actor_assessment(actor_id: int, assessment: str, current_user: UserContext | None = None) -> bool:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "assigned_to_user_id": 1})
    if not actor or not _can_access_actor(actor, current_user):
        return False
    value = str(assessment or "").strip().lower()
    if value not in {"yes", "no"}:
        return False
    col().update_one({"id": actor_id}, {"$set": {"assessment": value}})
    return True


def set_actor_status(actor_id: int, status: str, current_user: UserContext | None = None) -> bool:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "assigned_to_user_id": 1})
    if not actor or not _can_access_actor(actor, current_user):
        return False
    if status not in VALID_STATUSES:
        return False
    updates: Dict[str, Any] = {"status": status}
    if status != STATUS_PENDING:
        updates["pending_reviewed"] = False
    col().update_one({"id": actor_id}, {"$set": updates})
    return True


def finalize_pending_actor(actor_id: int, current_user: UserContext | None = None) -> bool:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "assessment": 1, "pending_reviewed": 1, "assigned_to_user_id": 1})
    if not actor or not actor.get("pending_reviewed") or not _can_access_actor(actor, current_user):
        return False

    assessment = str(actor.get("assessment") or "").strip().lower()
    if assessment.startswith("yes") or "threat actor" in assessment or assessment == "validated":
        next_status = STATUS_THREAT_ACTOR
    elif assessment.startswith("no") or "not threat" in assessment:
        next_status = STATUS_NOT_THREAT
    else:
        next_status = STATUS_PENDING

    col().update_one(
        {"id": actor_id},
        {"$set": {"status": next_status, "pending_reviewed": False}},
    )
    return True


def finalize_pending_actors(actor_ids: List[int], current_user: UserContext | None = None) -> int:
    if not actor_ids:
        return 0

    processed = 0
    for actor_id in actor_ids:
        if finalize_pending_actor(int(actor_id), current_user=current_user):
            processed += 1
    return processed


def set_pending_reviewed(actor_id: int, pending_reviewed: bool, current_user: UserContext | None = None) -> bool:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "assigned_to_user_id": 1})
    if not actor or not _can_access_actor(actor, current_user):
        return False
    col().update_one({"id": actor_id}, {"$set": {"pending_reviewed": pending_reviewed}})
    return True


def _execution_review_key(ref: Dict[str, Any]) -> str:
    payload = {
        "section": str(ref.get("section") or "").strip(),
        "title": str(ref.get("title") or "").strip(),
        "kind": str(ref.get("kind") or "").strip(),
        "evidence": str(ref.get("evidence") or "").strip(),
        "url": str(ref.get("url") or "").strip(),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha1(raw).hexdigest()


def _merge_execution_review(ref: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(ref)
    merged.setdefault("review_key", _execution_review_key(ref))
    return merged


def update_execution_review(actor_id: int, data: Dict[str, Any], current_user: UserContext | None = None) -> bool:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "references": 1, "assigned_to_user_id": 1})
    if not actor or not _can_access_actor(actor, current_user):
        return False

    review_key = str(data.get("review_key") or "").strip()
    if not review_key:
        return False

    refs = list(actor.get("references") or [])
    updated = False
    for idx, ref in enumerate(refs):
        if str(ref.get("section") or "").strip() != EXECUTION_SECTION_NAME:
            continue
        current_key = str(ref.get("review_key") or _execution_review_key(ref))
        if current_key != review_key:
            continue

        next_ref = dict(ref)
        next_ref["review_key"] = current_key
        if "review_status" in data and data.get("review_status") is not None:
            next_ref["review_status"] = _clean_text(data.get("review_status"))
        if "relation_is_related" in data:
            next_ref["relation_is_related"] = data.get("relation_is_related")
        if "relation_text" in data:
            next_ref["relation_text"] = _clean_text(data.get("relation_text"))
        if "relation_status" in data and data.get("relation_status") is not None:
            next_ref["relation_status"] = _clean_text(data.get("relation_status"))
        if "edited_title" in data:
            next_ref["edited_title"] = _clean_text(data.get("edited_title"))
        if "edited_kind" in data:
            next_ref["edited_kind"] = _clean_text(data.get("edited_kind"))
        if "edited_evidence" in data:
            next_ref["edited_evidence"] = _clean_text(data.get("edited_evidence"))
        if "edited_url" in data:
            next_ref["edited_url"] = _clean_text(data.get("edited_url"))

        refs[idx] = next_ref
        updated = True
        break

    if not updated:
        return False

    col().update_one({"id": actor_id}, {"$set": {"references": refs}})
    return True


def update_ttp_selection(actor_id: int, selected_technique_ids: List[str], current_user: UserContext | None = None) -> bool:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "assigned_to_user_id": 1})
    if not actor or not _can_access_actor(actor, current_user):
        return False

    state = get_actor_ttp_state(actor_id)
    valid_ids = state.get("valid_ids") or set()
    base_selected_ids = state.get("base_selected_ids") or set()

    selected_set = {
        str(tech_id or "").strip().upper()
        for tech_id in selected_technique_ids
        if str(tech_id or "").strip() and str(tech_id or "").strip().upper() in valid_ids
    }

    include_ids = sorted(selected_set - base_selected_ids)
    exclude_ids = sorted(base_selected_ids - selected_set)

    update_ops: Dict[str, Any] = {}
    if include_ids or exclude_ids:
        update_ops["$set"] = {"ttp_overrides": {"include": include_ids, "exclude": exclude_ids}}
    else:
        update_ops["$unset"] = {"ttp_overrides": ""}

    if update_ops:
        col().update_one({"id": actor_id}, update_ops)
    return True


def _norm(value: str | None) -> str:
    return str(value or "").strip().lower()


def _clean_text(value: str | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _to_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        src = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        src = [x.strip() for x in text.split(",")] if "," in text else [text]
    else:
        src = [str(value)]
    out: list[str] = []
    seen = set()
    for item in src:
        text = str(item).strip()
        key = _norm(text)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(text)
    return out
