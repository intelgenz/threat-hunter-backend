from __future__ import annotations

from app.db.mongo import STATUS_NOT_THREAT, STATUS_PENDING, STATUS_THREAT_ACTOR, col
from app.services.auth_service import UserContext


def get_stats(current_user: UserContext | None = None):
    totals = {"pending": 0, "validated": 0, "not_threat": 0, "total": 0}

    pipeline = []
    if current_user is not None and not current_user.is_admin:
        pipeline.append({"$match": {"assigned_to_user_id": current_user.id}})
    pipeline.append({"$group": {"_id": "$status", "count": {"$sum": 1}}})
    for row in col().aggregate(pipeline):
        status = row["_id"]
        if status == STATUS_PENDING:
            totals["pending"] += row["count"]
        elif status == STATUS_THREAT_ACTOR:
            totals["validated"] += row["count"]
        elif status == STATUS_NOT_THREAT:
            totals["not_threat"] += row["count"]
        totals["total"] += row["count"]

    return totals
