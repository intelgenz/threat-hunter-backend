from fastapi import APIRouter, BackgroundTasks, Depends

from app.services.seed_service import reseed_from_json
from app.services.auth_service import UserContext, require_roles

router = APIRouter()


@router.post("")
def seed(background_tasks: BackgroundTasks, path: str = "TA_Final.xlsx", current_user: UserContext = Depends(require_roles("admin"))):
    background_tasks.add_task(reseed_from_json, path)
    return {"ok": True, "status": "started"}
