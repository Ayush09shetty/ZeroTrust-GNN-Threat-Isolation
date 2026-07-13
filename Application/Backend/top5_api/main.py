from __future__ import annotations

from contextlib import asynccontextmanager

import torch
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .countermeasure import CLASS_NAMES
from .inference import infer_flow
from .loader import load_default_model_artifacts
from .schemas import FlowRequest, HealthResponse, PredictionResponse


@asynccontextmanager
async def lifespan(app: FastAPI):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model, bundle, cm_engine = load_default_model_artifacts()
    model = model.to(device)
    model.eval()

    app.state.device = device
    app.state.model = model
    app.state.bundle = bundle
    app.state.cm_engine = cm_engine
    yield


app = FastAPI(title="Top5 GraphSAGE IDS API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse)
async def health() -> dict:
    return {"status": "ok", "classes": CLASS_NAMES, "device": str(app.state.device)}


@app.post("/predict", response_model=PredictionResponse)
async def predict(flow: FlowRequest) -> PredictionResponse:
    result = infer_flow(
        flow=flow.model_dump(by_alias=True),
        model=app.state.model,
        bundle=app.state.bundle,
        device=app.state.device,
        countermeasure_engine=app.state.cm_engine,
    )
    return PredictionResponse(**result)
