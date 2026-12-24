"""Minimal FastAPI integration for the TrianSec SDK."""

import os

from fastapi import FastAPI
from triansec import setup_security

app = FastAPI(title="Protected API example")
security = setup_security(
    app,
    api_key=os.environ["TRIANSEC_API_KEY"],
    engine_url=os.getenv("TRIANSEC_ENGINE_URL", "https://api.triansec.com"),
    timeout=float(os.getenv("TRIANSEC_TIMEOUT", "1.0")),
    retry_count=0,
    fallback_action=os.getenv("TRIANSEC_FALLBACK_ACTION", "allow"),
    enable_cache=False,
)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/api/items/{item_id}")
async def get_item(item_id: str):
    return {"item_id": item_id}
