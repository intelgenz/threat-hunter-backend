from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import actors, auth, pending, seed, stats

app = FastAPI(title="Threat Actor Validator")

# Optional CORS. Keep permissive unless later restricted.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(actors.router, prefix="/actors", tags=["actors"])
app.include_router(auth.router, prefix="/auth", tags=["auth"])
app.include_router(pending.router, prefix="/pending", tags=["pending"])
app.include_router(seed.router, prefix="/seed", tags=["seed"])
app.include_router(stats.router, prefix="/stats", tags=["stats"])
