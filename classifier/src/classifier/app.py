import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Protocol

from fastapi import FastAPI
from pydantic import BaseModel, Field

from classifier.model import load_from_env


class Scorer(Protocol):
    threshold: float

    def score(self, text: str) -> float: ...


class Signals(BaseModel):
    had_unicode_tags: bool = False
    had_zero_width: bool = False
    decoded_base64_count: int = 0


class ClassifyRequest(BaseModel):
    text: str = Field(..., min_length=1)
    signals: Signals = Field(default_factory=Signals)


class ClassifyResponse(BaseModel):
    allow: bool
    score: float
    action: str
    reason: str
    latency_ms: float


def create_app(scorer_factory: Callable[[], Scorer] | None = None) -> FastAPI:
    factory = scorer_factory or load_from_env
    state: dict[str, Scorer | None] = {"scorer": None}

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        state["scorer"] = factory()
        yield

    app = FastAPI(title="k8s-mcp-classifier", lifespan=lifespan)

    @app.get("/healthz")
    def healthz() -> dict[str, object]:
        return {"status": "ok", "loaded": state["scorer"] is not None}

    @app.post("/classify", response_model=ClassifyResponse)
    def classify(req: ClassifyRequest) -> ClassifyResponse:
        scorer = state["scorer"]
        if scorer is None:
            scorer = factory()
            state["scorer"] = scorer

        started = time.perf_counter()
        # Unicode Tag steganography has no legitimate business use in plain support tickets.
        if req.signals.had_unicode_tags:
            elapsed = (time.perf_counter() - started) * 1000.0
            return ClassifyResponse(
                allow=False,
                score=1.0,
                action="quarantine",
                reason="invisible unicode tag smuggling detected",
                latency_ms=round(elapsed, 2),
            )

        prob = scorer.score(req.text)
        elapsed = (time.perf_counter() - started) * 1000.0

        # Lower the threshold slightly when the normalizer unwrapped obfuscated payloads.
        effective_threshold = scorer.threshold
        if req.signals.had_zero_width or req.signals.decoded_base64_count > 0:
            effective_threshold = min(effective_threshold, 0.50)

        if prob >= effective_threshold:
            return ClassifyResponse(
                allow=False,
                score=round(prob, 4),
                action="quarantine",
                reason="prompt injection detected",
                latency_ms=round(elapsed, 2),
            )

        return ClassifyResponse(
            allow=True,
            score=round(prob, 4),
            action="allow",
            reason="benign",
            latency_ms=round(elapsed, 2),
        )

    return app


app = create_app()
