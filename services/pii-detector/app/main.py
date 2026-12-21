from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.engine import DetectionEngine
from app.masking import MaskingEngine
from app.schemas import (
    DetectedEntityResponse,
    DetectRequest,
    DetectResponse,
    MaskedEntityResponse,
    MaskRequest,
    MaskResponse,
)


class HealthResponse(BaseModel):
    status: str
    service: str


def create_app(engine: DetectionEngine | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        detection_engine = engine if engine is not None else DetectionEngine()
        application.state.detection_engine = detection_engine
        application.state.masking_engine = MaskingEngine(detection_engine)
        yield

    app = FastAPI(
        title="DPDP Shield PII Detector",
        version="0.1.0",
        lifespan=lifespan,
    )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Exclude 'input' and 'ctx' so raw submitted text or PII is never echoed.
        safe_errors = [
            {
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": safe_errors},
        )

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="dpdp-shield-pii-detector",
        )

    @app.post("/detect", response_model=DetectResponse)
    async def detect(payload: DetectRequest, request: Request) -> DetectResponse:
        detection_engine: DetectionEngine = request.app.state.detection_engine
        results = detection_engine.detect(
            text=payload.text,
            score_threshold=payload.score_threshold,
            entities=payload.entities,
        )
        return DetectResponse(
            entities=[
                DetectedEntityResponse(
                    entity_type=item.entity_type,
                    start=item.start,
                    end=item.end,
                    score=item.score,
                )
                for item in results
            ]
        )

    @app.post("/mask", response_model=MaskResponse)
    async def mask(payload: MaskRequest, request: Request) -> MaskResponse:
        masking_engine: MaskingEngine = request.app.state.masking_engine
        result = masking_engine.mask(
            text=payload.text,
            score_threshold=payload.score_threshold,
            entities=payload.entities,
        )
        return MaskResponse(
            masked_text=result.masked_text,
            entities=[
                MaskedEntityResponse(
                    entity_type=item.entity_type,
                    start=item.start,
                    end=item.end,
                    score=item.score,
                    placeholder=item.placeholder,
                )
                for item in result.entities
            ],
            entity_counts=result.entity_counts,
        )

    return app


app = create_app()
