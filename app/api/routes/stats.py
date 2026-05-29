from fastapi import APIRouter
from fastapi import Depends

from app.services.stats_service import get_stats
from app.services.auth_service import UserContext, get_current_user

router = APIRouter()


@router.get("")
def stats(current_user: UserContext = Depends(get_current_user)):
    return get_stats(current_user)
