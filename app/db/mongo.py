from __future__ import annotations

import json
import csv
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import openpyxl
from pymongo import ASCENDING, MongoClient

from app.core.config import settings

DEFAULT_MERGED_INPUT_PATH = "TA_Final.xlsx"
URL_RE = re.compile(r"https?://[^\s<>\]\)\"']+", re.IGNORECASE)
HIGH_ASSESSMENT_RE = re.compile(r"^threat actor\s*\|\s*confidence:\s*high\s*\|", re.IGNORECASE)
NOT_ASSESSMENT_RE = re.compile(r"^not threat actor\b", re.IGNORECASE)
SECTION_RE = re.compile(
    r"^(aliases|motivation|source|type|operational model|victims|first victim date|last victim date|top sectors|top countries|all urls|ttp urls|execution chain urls)\b",
    re.IGNORECASE,
)
BLOCK_HEADER_RE = re.compile(r"^\s*(?P<title>[^|]+?)\s*\|\s*(?P<kind>[^|]+?)\s*\|\s*(?P<body>.*)$")

STATUS_PENDING = "pending"
STATUS_THREAT_ACTOR = "threat_actor"
STATUS_NOT_THREAT = "not_threat"
VALID_STATUSES = {STATUS_PENDING, STATUS_THREAT_ACTOR, STATUS_NOT_THREAT}

_client: Optional[MongoClient] = None


def _ensure_unique_index(collection, keys, name: str) -> None:
    existing = collection.index_information()
    spec = existing.get(name)
    if spec and not spec.get("unique"):
        collection.drop_index(name)
    collection.create_index(keys, unique=True, name=name)


def _get_db():
    global _client
    if _client is None:
        _client = MongoClient(settings.MONGO_URI, serverSelectionTimeoutMS=5000)
    db = _client.get_database(settings.MONGO_DB)
    db.threat_actors.create_index([("id", ASCENDING)], unique=True)
    db.threat_actors.create_index([("status", ASCENDING)])
    db.threat_actors.create_index([("name", ASCENDING)])
    db.threat_actors.create_index([("name_key", ASCENDING)], unique=True, partialFilterExpression={"name_key": {"$exists": True}})
    db.users.create_index([("email", ASCENDING)], unique=True)
    db.users.create_index([("role", ASCENDING)])
    db.assignments.create_index([("user_id", ASCENDING)])
    _ensure_unique_index(db.assignments, [("actor_id", ASCENDING)], "actor_id_1")
    return db


def col():
    return _get_db().threat_actors


def meta():
    return _get_db().meta


def users():
    return _get_db().users


def assignments():
    return _get_db().assignments


def reset_db() -> None:
    col().drop()
    assignments().delete_many({})
    meta().delete_one({"_id": "counters"})
    # Recreate indexes after drop.
    _get_db().threat_actors.create_index([("id", ASCENDING)], unique=True)
    _get_db().threat_actors.create_index([("status", ASCENDING)])
    _get_db().threat_actors.create_index([("name", ASCENDING)])
    _get_db().threat_actors.create_index([("name_key", ASCENDING)], unique=True, partialFilterExpression={"name_key": {"$exists": True}})


def alloc_entity_id() -> int:
    doc = meta().find_one_and_update(
        {"_id": "counters"},
        {"$inc": {"next_entity_id": 1}},
        upsert=True,
        return_document=True,
    )
    return doc["next_entity_id"]


def alloc_entity_id_range(count: int) -> tuple[int, int]:
    if count <= 0:
        return (0, -1)
    doc = meta().find_one_and_update(
        {"_id": "counters"},
        {"$inc": {"next_entity_id": count}},
        upsert=True,
        return_document=True,
    )
    end_id = int(doc["next_entity_id"])
    start_id = end_id - count + 1
    return (start_id, end_id)


def _split_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        raw_items = value
    else:
        text = str(value).strip()
        if not text:
            return []
        raw_items = re.split(r"[;,\n]\s*", text)
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_items:
        text = str(item).strip()
        key = text.lower()
        if not text or key in seen:
            continue
        seen.add(key)
        out.append(text)
    return out


def _split_urls(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        raw_items = value
    else:
        text = str(value).strip()
        if not text:
            return []
        raw_items = re.split(r"[;,\n]\s*", text)
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_items:
        text = str(item).strip()
        key = text.lower()
        if not text or key in seen:
            continue
        seen.add(key)
        out.append(text)
    return out


def _extract_urls(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        raw_text = "\n".join(str(item) for item in value)
    else:
        raw_text = str(value)
    out: List[str] = []
    seen: set[str] = set()
    for match in URL_RE.finditer(raw_text):
        url = match.group(0).rstrip(".,;:")
        key = url.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
    return out


def _get_field(row: Dict[str, Any], *names: str) -> Any:
    for name in names:
        if name in row and row[name] not in (None, ""):
            return row[name]
    return None


def _clean_line(text: Any) -> str:
    return re.sub(r"^[\-\*•]+\s*", "", str(text or "").strip())


def _normalize_assessment(value: Any) -> tuple[str | None, str]:
    text = str(value or "").strip()
    if not text:
        return (None, STATUS_PENDING)
    low = text.lower()
    if HIGH_ASSESSMENT_RE.match(low):
        return ("yes", STATUS_PENDING)
    if NOT_ASSESSMENT_RE.match(low):
        return ("no", STATUS_NOT_THREAT)
    return ("no", STATUS_PENDING)


def _parse_references(value: Any) -> List[Dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, list):
        raw_lines = [str(item) for item in value]
    else:
        raw_lines = str(value).splitlines()

    refs: List[Dict[str, Any]] = []
    ref_index: Dict[tuple[str | None, str | None], Dict[str, Any]] = {}
    current_section: str | None = None

    for raw_line in raw_lines:
        line = _clean_line(raw_line)
        if not line:
            continue
        if SECTION_RE.match(line) and not URL_RE.search(line):
            current_section = line
            continue

        match = URL_RE.search(line)
        if match:
            url = match.group(0).rstrip(".,;:")
            prefix = line[: match.start()].strip(" |:-")
            key = (current_section, url)
            item = ref_index.get(key)
            if item is None and refs:
                last = refs[-1]
                if last.get("section") == current_section and not last.get("url"):
                    last["url"] = url
                    item = last
                    ref_index[key] = item
            if item is None:
                item = {"section": current_section, "evidence": prefix or None, "url": url}
                refs.append(item)
                ref_index[key] = item
            elif prefix:
                existing = str(item.get("evidence") or "").strip()
                if prefix not in existing:
                    item["evidence"] = f"{existing}\n{prefix}".strip() if existing else prefix
            continue

        key = (current_section, None)
        item = ref_index.get(key)
        if item is None:
            item = {"section": current_section, "evidence": line, "url": None}
            refs.append(item)
            ref_index[key] = item
        else:
            existing = str(item.get("evidence") or "").strip()
            if line not in existing:
                item["evidence"] = f"{existing}\n{line}".strip() if existing else line

    return refs


def _split_block_entry(line: str) -> tuple[str | None, str | None, str | None, str | None]:
    text = str(line or "").strip()
    if not text:
        return (None, None, None, None)

    url: str | None = None
    match = URL_RE.search(text)
    if match:
        url = match.group(0).rstrip(".,;:")
        text = f"{text[: match.start()]} {text[match.end():]}".strip(" |:-")

    parts = [part.strip() for part in re.split(r"\s*\|\s*", text) if part.strip()]
    if len(parts) < 3:
        return (None, None, None, url)

    title = parts[0] or None
    kind = parts[1] or None
    body = " | ".join(parts[2:]).strip() or None
    return (title, kind, body, url)


def _parse_block_references(value: Any, section_name: str) -> List[Dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, list):
        raw_lines = [str(item) for item in value]
    else:
        raw_lines = str(value).splitlines()

    refs: List[Dict[str, Any]] = []
    ref_index: Dict[tuple[str, str | None, str | None, str | None, str | None], Dict[str, Any]] = {}
    buffer: List[str] = []
    title: str | None = None
    kind: str | None = None

    def emit(current_title: str | None, current_kind: str | None, evidence: str | None, url: str | None) -> None:
        key = (section_name, current_title, current_kind, evidence, url)
        item = ref_index.get(key)
        if item is None:
            item = {"section": section_name, "title": current_title, "kind": current_kind, "evidence": evidence, "url": url}
            refs.append(item)
            ref_index[key] = item
        elif evidence:
            existing = str(item.get("evidence") or "").strip()
            if evidence not in existing:
                item["evidence"] = f"{existing}\n{evidence}".strip() if existing else evidence

    for raw_line in raw_lines:
        line = _clean_line(raw_line)
        if not line:
            continue
        if SECTION_RE.match(line) and not URL_RE.search(line):
            continue

        parsed_title, parsed_kind, parsed_body, parsed_url = _split_block_entry(line)
        if parsed_title is not None and parsed_kind is not None:
            if buffer and title is not None and kind is not None:
                evidence = "\n".join(part for part in buffer if part).strip() or None
                if evidence or title or kind:
                    emit(title, kind, evidence, None)
                buffer = []
                title = None
                kind = None

            if parsed_url:
                emit(parsed_title, parsed_kind, parsed_body, parsed_url)
                continue

            title = parsed_title
            kind = parsed_kind
            buffer = [parsed_body] if parsed_body else []
            continue

        match = URL_RE.search(line)
        if match:
            url = match.group(0).rstrip(".,;:")
            prefix = line[: match.start()].strip(" |:-")
            if prefix:
                buffer.append(prefix)
            evidence = "\n".join(part for part in buffer if part).strip() or None
            emit(title, kind, evidence, url)
            buffer = []
            title = None
            kind = None
            continue

        if title is None and kind is None and BLOCK_HEADER_RE.match(line):
            header = BLOCK_HEADER_RE.match(line)
            if header:
                title = header.group("title").strip() or None
                kind = header.group("kind").strip() or None
                body = header.group("body").strip()
                buffer = [body] if body else []
                continue

        buffer.append(line)

    return refs


def _parse_assessment_status(value: Any) -> str:
    return _normalize_assessment(value)[1]


def load_seed_rows(path: str = DEFAULT_MERGED_INPUT_PATH) -> List[Dict[str, Any]]:
    p = Path(path)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[3] / p
    if not p.exists():
        return []
    if p.suffix.lower() in {".xlsx", ".xlsm", ".xltx", ".xltm"}:
        wb = openpyxl.load_workbook(p, read_only=True, data_only=True)
        ws = wb.active
        headers = [str(ws.cell(1, col).value or "").strip() for col in range(1, ws.max_column + 1)]
        rows: List[Dict[str, Any]] = []
        for row_num in range(2, ws.max_row + 1):
            raw = {
                headers[col - 1]: ws.cell(row_num, col).value
                for col in range(1, ws.max_column + 1)
                if headers[col - 1]
            }
            name = str(raw.get("Name") or "").strip()
            if not name:
                continue
            status = _parse_assessment_status(raw.get("Assessment"))
            rows.append(
                {
                    "name": name,
                    "aliases": _split_list(_get_field(raw, "Aliases")),
                    "motivation": _split_list(_get_field(raw, "Motivation")),
                    "source": _get_field(raw, "Source"),
                    "type": _get_field(raw, "Type"),
                    "operational_model": _get_field(raw, "Operational Model"),
                    "victims": _split_list(_get_field(raw, "Victims")),
                    "last_victim": _get_field(raw, "Last Victim"),
                    "last_victim_date": _get_field(raw, "Last Victim Date"),
                    "first_victim_date": _get_field(raw, "First Victim Date"),
                    "top_sectors": _split_list(_get_field(raw, "Top Sectors")),
                    "top_countries": _split_list(_get_field(raw, "Top Countries")),
                    "ttp_urls": _extract_urls(_get_field(raw, "TTP URLs", "TTPs and URLs", "ttp_urls")),
                    "execution_chain_urls": _extract_urls(_get_field(raw, "Execution Chain URLs", "Execution Paths and URLs", "execution_chain_urls")),
                    "status": status,
                    "assessment": _normalize_assessment(_get_field(raw, "Assessment"))[0],
                    "references": _parse_references(_get_field(raw, "Links"))
                    + _parse_block_references(_get_field(raw, "TTPs and URLs", "TTP URLs", "ttp_urls"), "TTPs and URLs")
                    + _parse_block_references(_get_field(raw, "Execution Paths and URLs", "Execution Chain URLs", "execution_chain_urls"), "Execution Paths and URLs"),
                }
            )
        return rows
    if p.suffix.lower() == ".csv":
        with p.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            rows: List[Dict[str, Any]] = []
            for raw in reader:
                name = str(_get_field(raw, "Name", "name") or "").strip()
                if not name:
                    continue
                status = _parse_assessment_status(_get_field(raw, "Assessment", "assessment"))
                rows.append(
                    {
                        "name": name,
                        "aliases": _split_list(_get_field(raw, "Aliases", "aliases")),
                        "motivation": _split_list(_get_field(raw, "Motivation", "motivation")),
                        "source": _get_field(raw, "Source", "source"),
                        "type": _get_field(raw, "Type", "type"),
                        "operational_model": _get_field(raw, "Operational Model", "operational_model"),
                        "victims": _split_list(_get_field(raw, "Victims", "victims")),
                        "last_victim": _get_field(raw, "Last Victim", "last_victim"),
                        "last_victim_date": _get_field(raw, "Last Victim Date", "last_victim_date"),
                        "first_victim_date": _get_field(raw, "First Victim Date", "first_victim_date"),
                        "top_sectors": _split_list(_get_field(raw, "Top Sectors", "top_sectors")),
                        "top_countries": _split_list(_get_field(raw, "Top Countries", "top_countries")),
                        "ttp_urls": _extract_urls(_get_field(raw, "TTP URLs", "TTPs and URLs", "ttp_urls")),
                        "execution_chain_urls": _extract_urls(_get_field(raw, "Execution Chain URLs", "Execution Paths and URLs", "execution_chain_urls")),
                        "status": status,
                        "assessment": _normalize_assessment(_get_field(raw, "Assessment", "assessment"))[0],
                        "references": _parse_references(_get_field(raw, "Links", "links"))
                        + _parse_block_references(_get_field(raw, "TTPs and URLs", "TTP URLs", "ttp_urls"), "TTPs and URLs")
                        + _parse_block_references(_get_field(raw, "Execution Paths and URLs", "Execution Chain URLs", "execution_chain_urls"), "Execution Paths and URLs"),
                    }
                )
            return rows
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError):
        return []
    if not isinstance(data, list):
        return []
    rows: List[Dict[str, Any]] = []
    for raw in data:
        if not isinstance(raw, dict):
            continue
        name = str(_get_field(raw, "Name", "name") or "").strip()
        if not name:
            continue
        status = _parse_assessment_status(_get_field(raw, "Assessment", "assessment"))
        rows.append(
            {
                "name": name,
                "aliases": _split_list(_get_field(raw, "Aliases", "aliases")),
                "motivation": _split_list(_get_field(raw, "Motivation", "motivation")),
                "source": _get_field(raw, "Source", "source"),
                "type": _get_field(raw, "Type", "type"),
                "operational_model": _get_field(raw, "Operational Model", "operational_model"),
                "victims": _split_list(_get_field(raw, "Victims", "victims")),
                "last_victim": _get_field(raw, "Last Victim", "last_victim"),
                "last_victim_date": _get_field(raw, "Last Victim Date", "last_victim_date"),
                "first_victim_date": _get_field(raw, "First Victim Date", "first_victim_date"),
                "top_sectors": _split_list(_get_field(raw, "Top Sectors", "top_sectors")),
                "top_countries": _split_list(_get_field(raw, "Top Countries", "top_countries")),
                "ttp_urls": _extract_urls(_get_field(raw, "TTP URLs", "TTPs and URLs", "ttp_urls")),
                "execution_chain_urls": _extract_urls(_get_field(raw, "Execution Chain URLs", "Execution Paths and URLs", "execution_chain_urls")),
                "status": status,
                "assessment": _normalize_assessment(_get_field(raw, "Assessment", "assessment"))[0],
                "references": _parse_references(_get_field(raw, "Links", "links"))
                + _parse_block_references(_get_field(raw, "TTPs and URLs", "TTP URLs", "ttp_urls"), "TTPs and URLs")
                + _parse_block_references(_get_field(raw, "Execution Paths and URLs", "Execution Chain URLs", "execution_chain_urls"), "Execution Paths and URLs"),
            }
        )
    return rows
