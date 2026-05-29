from fastapi import APIRouter, Depends, HTTPException

from app.schemas.actor import (
    AssessmentUpdate,
    BulkFinalizeUpdate,
    ActorProfileUpdate,
    ActorStatusUpdate,
    ExecutionReviewUpdate,
    PendingReviewUpdate,
    TTPEditUpdate,
)
from app.services.auth_service import UserContext, get_current_user
from app.services import actor_service, web_intel_service
from app.services.attack_matrix_service import get_attack_technique_editor, get_attack_technique_matrix

router = APIRouter()


@router.get("")
def list_actors(
    search: str = "",
    status: str | None = None,
    assignment: str = "all",
    current_user: UserContext = Depends(get_current_user),
):
    rows = actor_service.get_all_actors_flat(search, current_user=current_user, assignment_filter=assignment)
    if status:
        rows = [r for r in rows if r.get("status") == status]
    return rows


@router.get("/{actor_id}")
def get_actor(actor_id: int, current_user: UserContext = Depends(get_current_user)):
    actor = actor_service.get_actor_by_id(actor_id, current_user=current_user)
    if not actor:
        raise HTTPException(status_code=404, detail="Not found")
    return actor


@router.get("/{actor_id}/aliases")
def get_actor_aliases(actor_id: int, current_user: UserContext = Depends(get_current_user)):
    return actor_service.get_actor_aliases(actor_id, current_user=current_user)


@router.get("/{actor_id}/web-intel")
def get_web_intel(actor_id: int, max_results: int = 5, current_user: UserContext = Depends(get_current_user)):
    if not actor_service.get_actor_by_id(actor_id, current_user=current_user):
        raise HTTPException(status_code=404, detail="Not found")
    return web_intel_service.run_web_intel(actor_id, max_results=max_results)


@router.get("/{actor_id}/ttp-matrix")
def get_ttp_matrix(actor_id: int, current_user: UserContext = Depends(get_current_user)):
    if not actor_service.get_actor_by_id(actor_id, current_user=current_user):
        raise HTTPException(status_code=404, detail="Not found")
    return get_attack_technique_matrix(actor_id)


@router.get("/{actor_id}/ttp-editor")
def get_ttp_editor(actor_id: int, current_user: UserContext = Depends(get_current_user)):
    if not actor_service.get_actor_by_id(actor_id, current_user=current_user):
        raise HTTPException(status_code=404, detail="Not found")
    return get_attack_technique_editor(actor_id)


@router.post("/{actor_id}/pending-checked")
def set_pending_review_state(actor_id: int, payload: PendingReviewUpdate, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.set_pending_reviewed(actor_id, payload.pending_reviewed, current_user=current_user)
    if not ok:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.post("/{actor_id}/assessment")
def set_actor_assessment(actor_id: int, payload: AssessmentUpdate, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.set_actor_assessment(actor_id, payload.assessment, current_user=current_user)
    if not ok:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.post("/{actor_id}/status")
def set_actor_status(actor_id: int, payload: ActorStatusUpdate, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.set_actor_status(actor_id, payload.status, current_user=current_user)
    if not ok:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.post("/{actor_id}/finalize")
def finalize_actor(actor_id: int, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.finalize_pending_actor(actor_id, current_user=current_user)
    if not ok:
        raise HTTPException(status_code=400, detail="Actor must be checked before finalizing")
    return {"ok": True}


@router.post("/finalize-bulk")
def finalize_bulk(payload: BulkFinalizeUpdate, current_user: UserContext = Depends(get_current_user)):
    processed = actor_service.finalize_pending_actors(payload.actor_ids, current_user=current_user)
    return {"ok": True, "processed": processed}


@router.post("/{actor_id}/profile")
def update_profile(actor_id: int, payload: ActorProfileUpdate, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.update_actor_profile(actor_id, payload.dict(), current_user=current_user)
    if not ok:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.post("/{actor_id}/execution-review")
def update_execution_review(actor_id: int, payload: ExecutionReviewUpdate, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.update_execution_review(actor_id, payload.dict(), current_user=current_user)
    if not ok:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}


@router.post("/{actor_id}/ttp-selection")
def update_ttp_selection(actor_id: int, payload: TTPEditUpdate, current_user: UserContext = Depends(get_current_user)):
    ok = actor_service.update_ttp_selection(actor_id, payload.selected_technique_ids, current_user=current_user)
    if not ok:
        raise HTTPException(status_code=404, detail="Not found")
    return {"ok": True}
