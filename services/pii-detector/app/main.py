from fastapi import FastAPI
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    service: str


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="DPDP Shield PII Detector", version="0.1.0")

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="dpdp-shield-pii-detector",
        )

    return app


app = create_app()
