from __future__ import annotations

from typing import Any, Dict, List

from app.services import actor_service


def _list_to_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join([str(x).strip() for x in value if str(x).strip()])
    return str(value).strip()


def _build_web_intel_sections(actor: Dict[str, Any], aliases: List[str]) -> List[Dict[str, str]]:
    name = str(actor.get("name") or "").strip()
    alias_text = ", ".join(aliases[:6]) if aliases else ""
    section_inputs = {
        "Threat Actor": name,
        "Aliases": alias_text,
        "Source": actor.get("source") or "",
        "Type": actor.get("type") or "",
        "Operational Model": actor.get("operational_model") or "",
        "Victims": actor.get("victims") or "",
        "Last Victim": actor.get("last_victim") or "",
        "Last Victim Date": actor.get("last_victim_date") or "",
        "First Victim Date": actor.get("first_victim_date") or "",
        "Top Sectors": _list_to_text(actor.get("top_sectors")),
        "Top Countries": _list_to_text(actor.get("top_countries")),
        "Motivation": _list_to_text(actor.get("motivation")),
    }
    sections = []
    for label, context in section_inputs.items():
        q = f"\"{name}\" threat actor {label.lower()} {str(context).strip()}".strip()
        sections.append({"label": label, "query": q})
    return sections


def _ddgs_text_search(query: str, max_results: int = 5) -> Dict[str, Any]:
    try:
        from ddgs import DDGS
    except Exception as exc:  # pragma: no cover
        return {"error": f"duckduckgo_search not available: {exc}", "results": []}

    results = []
    try:
        with DDGS() as ddgs:
            for item in ddgs.text(query, max_results=max_results):
                results.append(
                    {
                        "title": item.get("title"),
                        "href": item.get("href"),
                        "body": item.get("body"),
                    }
                )
    except Exception as exc:  # pragma: no cover
        return {"error": str(exc), "results": []}

    return {"results": results}


def run_web_intel(actor_id: int, max_results: int = 5) -> List[Dict[str, Any]]:
    actor = actor_service.get_actor_by_id(actor_id)
    if not actor:
        return []

    alias_rows = actor_service.get_actor_aliases(actor_id)
    alias_values = [a.get("alias", "") for a in alias_rows if str(a.get("alias", "")).strip()]

    out = []
    for sec in _build_web_intel_sections(actor, alias_values):
        sr = _ddgs_text_search(sec["query"], max_results=max_results)
        out.append(
            {
                "label": sec["label"],
                "query": sec["query"],
                "error": sr.get("error"),
                "results": sr.get("results", []),
            }
        )
    return out
