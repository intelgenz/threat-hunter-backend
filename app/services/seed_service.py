from __future__ import annotations

from typing import Any, Dict, List

from pymongo.errors import BulkWriteError

from app.db.mongo import alloc_entity_id_range, col, load_seed_rows, reset_db
from app.utils.text import name_key

STATUS_PENDING = "pending"
STATUS_THREAT_ACTOR = "threat_actor"
STATUS_NOT_THREAT = "not_threat"
VALID_STATUSES = {STATUS_PENDING, STATUS_THREAT_ACTOR, STATUS_NOT_THREAT}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _normalize_status(value: Any, default: str = STATUS_PENDING) -> str:
    if isinstance(value, bool):
        return STATUS_PENDING
    if isinstance(value, int):
        return STATUS_PENDING
    if isinstance(value, str):
        low = value.strip().lower()
        if low in VALID_STATUSES:
            return low
        if low in {"validated", "valid", "true", "1", "yes", "y", "threat", "threat actor", "threat_actor"}:
            return STATUS_PENDING
        if low in {"not threat", "not_threat", "not threat actor", "not_threat_actor", "false", "0", "no", "n"}:
            return STATUS_NOT_THREAT
        if low in {"pending", "pending validation", "unvalidated"}:
            return STATUS_PENDING
    return default


def _build_doc(row: Dict[str, Any], entity_id: int) -> Dict[str, Any]:
    status = _normalize_status(row.get("status", row.get("validated")), STATUS_PENDING)
    primary_name = str(row.get("name", "")).strip()
    return {
        "id": entity_id,
        "name": primary_name,
        "name_key": name_key(primary_name),
        "status": status,
        "aliases": [{"id": i + 1, "alias": a} for i, a in enumerate(row.get("aliases", []) or [])],
        "motivation": row.get("motivation") or [],
        "source": row.get("source"),
        "type": row.get("type"),
        "operational_model": row.get("operational_model"),
        "victims": row.get("victims"),
        "last_victim": row.get("last_victim"),
        "last_victim_date": row.get("last_victim_date"),
        "first_victim_date": row.get("first_victim_date"),
        "top_sectors": row.get("top_sectors") or [],
        "top_countries": row.get("top_countries") or [],
        "ttp_urls": row.get("ttp_urls") or [],
        "execution_chain_urls": row.get("execution_chain_urls") or [],
        "assessment": row.get("assessment"),
        "references": row.get("references") or [],
    }


def _build_update_fields(row: Dict[str, Any]) -> Dict[str, Any]:
    updates: Dict[str, Any] = {}
    for key in ("ttp_urls", "execution_chain_urls"):
        value = row.get(key) or []
        if value:
            updates[key] = value
    return updates


def seed_from_json(path: str = "TA_Final.xlsx", assume_empty: bool = False, batch_size: int = 1000) -> int:
    rows = load_seed_rows(path)
    if not rows:
        return 0
    inserted = 0
    batch_rows: List[Dict[str, Any]] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name", "")).strip()
        if not name:
            continue
        key = name_key(name)
        existing = None if assume_empty else col().find_one({"name_key": key})
        if existing:
            updates = _build_update_fields(row)
            if updates:
                col().update_one({"name_key": key}, {"$set": updates})
            continue
        batch_rows.append(row)

        if len(batch_rows) >= batch_size:
            inserted += _flush_batch(batch_rows)
            batch_rows = []

    if batch_rows:
        inserted += _flush_batch(batch_rows)

    return inserted


def _flush_batch(rows: List[Dict[str, Any]]) -> int:
    if not rows:
        return 0
    entity_start, entity_end = alloc_entity_id_range(len(rows))

    docs: List[Dict[str, Any]] = []
    current_id = entity_start
    for row in rows:
        docs.append(_build_doc(row, current_id))
        current_id += 1

    try:
        result = col().insert_many(docs, ordered=False)
        return len(result.inserted_ids)
    except BulkWriteError as exc:
        return len(exc.details.get("insertedIds", []))


def reseed_from_json(path: str = "TA_Final.xlsx") -> int:
    reset_db()
    return seed_from_json(path, assume_empty=True)
