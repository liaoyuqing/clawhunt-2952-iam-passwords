"""FastAPI application exposing the IAM password endpoints."""

from __future__ import annotations

from fastapi import FastAPI

from app.iam.router import router as iam_router


def create_app() -> FastAPI:
    """Build the ASGI application."""

    application = FastAPI(
        title="Member Space Platform IAM password service",
        version="1.0.0",
    )
    application.include_router(iam_router)
    return application


app = create_app()

