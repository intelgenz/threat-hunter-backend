from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.db.mongo import col

TTP_SECTION = "TTPs and URLs"

STOPWORDS = {
    "and",
    "or",
    "the",
    "of",
    "to",
    "for",
    "with",
    "via",
    "using",
    "use",
    "used",
    "in",
    "on",
    "by",
    "into",
    "from",
    "a",
    "an",
    "as",
    "at",
    "control",
    "mechanism",
    "attack",
    "adversary",
    "adversaries",
    "technique",
    "techniques",
}


def _root_dir() -> Path:
    return Path(__file__).resolve().parents[3]


@lru_cache(maxsize=1)
def _load_attack_cache() -> Dict[str, Any]:
    path = _root_dir() / "attack_v19_cache.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {"tactic_order": [], "technique_catalog": []}
    return data


def _normalize(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(value or "").lower()).strip()


def _tokenize(value: str | None) -> List[str]:
    return [token for token in _normalize(value).split() if token and token not in STOPWORDS and len(token) > 1]


def _get_ttp_refs(actor: Dict[str, Any]) -> List[Dict[str, Any]]:
    refs = []
    for ref in actor.get("references") or []:
        if str(ref.get("section") or "").strip() != TTP_SECTION:
            continue
        refs.append(ref)
    return refs


def _clean_id_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        raw_items = value
    else:
        raw_items = [value]
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_items:
        text = str(item or "").strip()
        key = text.upper()
        if not text or key in seen:
            continue
        seen.add(key)
        out.append(text)
    return out


def _get_ttp_overrides(actor: Dict[str, Any]) -> tuple[List[str], List[str]]:
    raw = actor.get("ttp_overrides")
    if isinstance(raw, dict):
        include = _clean_id_list(raw.get("include") or raw.get("included") or raw.get("selected"))
        exclude = _clean_id_list(raw.get("exclude") or raw.get("removed"))
        return include, exclude
    if isinstance(raw, list):
        return _clean_id_list(raw), []
    return [], []


def _source_text(ref: Dict[str, Any]) -> str:
    return " ".join(
        part
        for part in [
            str(ref.get("title") or "").strip(),
            str(ref.get("kind") or "").strip(),
            str(ref.get("evidence") or "").strip(),
            str(ref.get("url") or "").strip(),
        ]
        if part
    )


def _tech_search_terms(tech: Dict[str, Any]) -> List[str]:
    name = str(tech.get("name") or "").strip()
    short_name = name.split(": ", 1)[1].strip() if ": " in name else ""
    terms = [str(tech.get("id") or "").strip(), name, short_name, str(tech.get("sub_technique_of") or "").strip()]
    return [term for term in terms if term]


def _match_score(ref_text: str, tech: Dict[str, Any]) -> int:
    text = _normalize(ref_text)
    if not text:
        return 0

    score = 0
    for term in _tech_search_terms(tech):
        if not term:
            continue
        normalized_term = _normalize(term)
        if not normalized_term:
            continue
        if re.search(rf"\b{re.escape(normalized_term)}\b", text):
            if term == tech.get("id"):
                return 1000
            if term == tech.get("name"):
                score = max(score, 300)
            elif ":" in str(tech.get("name") or "") and term == str(tech.get("name") or "").split(": ", 1)[1].strip():
                score = max(score, 260)
            else:
                score = max(score, 200)
            continue

        tech_tokens = [token for token in _tokenize(term)]
        if not tech_tokens:
            continue
        hits = sum(1 for token in tech_tokens if token in text)
        if hits and hits >= max(1, len(tech_tokens) // 2):
            score = max(score, 40 + hits)
    return score


def _citations_for_refs(refs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    citation_map: Dict[str, int] = {}
    next_citation = 1
    out: List[Dict[str, Any]] = []
    seen = set()

    for ref in refs:
        url = str(ref.get("url") or "").strip()
        if not url:
            continue
        if url not in citation_map:
            citation_map[url] = next_citation
            next_citation += 1
        citation = citation_map[url]
        key = (citation, url)
        if key in seen:
            continue
        seen.add(key)
        out.append({"citation": citation, "url": url, "title": ref.get("title"), "evidence": ref.get("evidence")})
    return out


def _build_ttp_state(actor: Dict[str, Any]) -> Dict[str, Any]:
    cache = _load_attack_cache()
    tactic_order = cache.get("tactic_order") or []
    technique_catalog = cache.get("technique_catalog") or []
    technique_by_id: Dict[str, Dict[str, Any]] = {}
    techniques_by_tactic: Dict[str, List[Dict[str, Any]]] = {}

    for tech in technique_catalog:
        tech_id = str(tech.get("id") or "").strip()
        if tech_id:
            technique_by_id[tech_id] = tech
        for tactic in tech.get("tactics") or []:
            tactic_name = str(tactic or "").strip()
            if not tactic_name:
                continue
            techniques_by_tactic.setdefault(tactic_name, []).append(tech)

    ttp_refs = _get_ttp_refs(actor)
    matched_by_tech_id: Dict[str, Dict[str, Any]] = {}
    for ref in ttp_refs:
        text = _source_text(ref)
        if not text:
            continue
        best: Optional[Dict[str, Any]] = None
        best_score = 0
        for tech in technique_catalog:
            score = _match_score(text, tech)
            if score > best_score:
                best_score = score
                best = tech
        if not best or best_score <= 0:
            continue
        tech_id = str(best.get("id") or "").strip()
        if not tech_id:
            continue
        bucket = matched_by_tech_id.setdefault(
            tech_id,
            {
                "id": tech_id,
                "name": best.get("name"),
                "description": best.get("description"),
                "platforms": best.get("platforms") or [],
                "is_subtechnique": bool(best.get("is_subtechnique")),
                "sub_technique_of": best.get("sub_technique_of") or "",
                "tactics": best.get("tactics") or [],
                "refs": [],
            },
        )
        bucket["refs"].append(ref)

    base_selected_ids = set(matched_by_tech_id.keys())
    include_ids, exclude_ids = _get_ttp_overrides(actor)
    valid_ids = set(technique_by_id.keys())
    include_set = {tech_id for tech_id in include_ids if tech_id in valid_ids}
    exclude_set = {tech_id for tech_id in exclude_ids if tech_id in valid_ids}
    selected_ids = (base_selected_ids | include_set) - exclude_set

    return {
        "tactic_order": tactic_order,
        "technique_by_id": technique_by_id,
        "techniques_by_tactic": techniques_by_tactic,
        "matched_by_tech_id": matched_by_tech_id,
        "base_selected_ids": base_selected_ids,
        "include_ids": include_set,
        "exclude_ids": exclude_set,
        "selected_ids": selected_ids,
        "valid_ids": valid_ids,
    }


def get_attack_technique_matrix(actor_id: int) -> List[Dict[str, Any]]:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "references": 1, "ttp_overrides": 1})
    if not actor:
        return []

    state = _build_ttp_state(actor)
    if not state["selected_ids"]:
        return []

    tactic_rows: List[Dict[str, Any]] = []
    for tactic in state["tactic_order"]:
        tactic_name = str(tactic.get("tactic") or "").strip()
        tactic_id = str(tactic.get("tactic_id") or "").strip()
        if not tactic_name:
            continue
        techniques = []
        for tech in state["techniques_by_tactic"].get(tactic_name, []):
            tech_id = str(tech.get("id") or "").strip()
            if tech_id not in state["selected_ids"]:
                continue
            bucket = state["matched_by_tech_id"].get(tech_id)
            source_refs = _citations_for_refs(bucket["refs"]) if bucket else []
            techniques.append(
                {
                    "id": tech_id,
                    "name": tech.get("name"),
                    "description": tech.get("description"),
                    "platforms": tech.get("platforms") or [],
                    "is_subtechnique": bool(tech.get("is_subtechnique")),
                    "sub_technique_of": tech.get("sub_technique_of") or "",
                    "source_refs": source_refs,
                    "selection_origin": "manual" if tech_id not in state["base_selected_ids"] else "reference",
                }
            )
        if techniques:
            tactic_rows.append({"tactic": tactic_name, "tactic_id": tactic_id, "techniques": techniques})
    return tactic_rows


def get_attack_technique_editor(actor_id: int) -> List[Dict[str, Any]]:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "references": 1, "ttp_overrides": 1})
    if not actor:
        return []

    state = _build_ttp_state(actor)
    editor_rows: List[Dict[str, Any]] = []

    for tactic in state["tactic_order"]:
        tactic_name = str(tactic.get("tactic") or "").strip()
        tactic_id = str(tactic.get("tactic_id") or "").strip()
        if not tactic_name:
            continue

        techniques: List[Dict[str, Any]] = []
        for tech in state["techniques_by_tactic"].get(tactic_name, []):
            tech_id = str(tech.get("id") or "").strip()
            if not tech_id:
                continue
            base_selected = tech_id in state["base_selected_ids"]
            selected = tech_id in state["selected_ids"]
            if selected:
                edit_status = "selected"
            elif base_selected:
                edit_status = "removed"
            else:
                edit_status = "available"
            bucket = state["matched_by_tech_id"].get(tech_id)
            source_refs = _citations_for_refs(bucket["refs"]) if bucket else []
            techniques.append(
                {
                    "id": tech_id,
                    "name": tech.get("name"),
                    "description": tech.get("description"),
                    "platforms": tech.get("platforms") or [],
                    "is_subtechnique": bool(tech.get("is_subtechnique")),
                    "sub_technique_of": tech.get("sub_technique_of") or "",
                    "source_refs": source_refs,
                    "base_selected": base_selected,
                    "selected": selected,
                    "edit_status": edit_status,
                }
            )

        editor_rows.append({"tactic": tactic_name, "tactic_id": tactic_id, "techniques": techniques})

    return editor_rows


def get_actor_ttp_state(actor_id: int) -> Dict[str, Any]:
    actor = col().find_one({"id": actor_id}, {"_id": 0, "references": 1, "ttp_overrides": 1})
    if not actor:
        return {
            "base_selected_ids": set(),
            "selected_ids": set(),
            "valid_ids": set(),
        }
    return _build_ttp_state(actor)
