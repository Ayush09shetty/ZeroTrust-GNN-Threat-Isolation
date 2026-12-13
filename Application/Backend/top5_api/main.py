from __future__ import annotations

from contextlib import asynccontextmanager
import os
from pathlib import Path

import torch
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .countermeasure import CLASS_NAMES as TOP5_CLASS_NAMES
from .inference import infer_flow
from .loader import load_default_model_artifacts
from .schemas import FlowRequest, HealthResponse, PredictionResponse
from .temporal_model import CLASS_NAMES as TEMPORAL_CLASS_NAMES
from .temporal_model import load_temporal_model, predict_temporal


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
    app.state.temporal_enabled = os.getenv("TEMPORAL_GNN_ENABLED", "true").lower() == "true"
    app.state.temporal_model = None
    app.state.temporal_normalization = None
    if app.state.temporal_enabled:
        project_root = Path(__file__).resolve().parents[3]
        app.state.temporal_model, app.state.temporal_normalization = load_temporal_model(
            project_root / "Custom" / "gnn-model" / "temporal_gnn_results" / "temporal_gnn_best.pt",
            project_root / "Custom" / "gnn-model" / "temporal_gnn_results" / "feature_normalization.pt",
            device,
        )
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
    return {
        "status": "ok",
        "classes": TOP5_CLASS_NAMES,
        "device": str(app.state.device),
        "temporal_gnn_enabled": app.state.temporal_enabled,
        "temporal_classes": TEMPORAL_CLASS_NAMES,
    }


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


@app.post("/predict-temporal")
async def predict_temporal_window(payload: dict) -> dict:
    if not app.state.temporal_enabled:
        raise HTTPException(status_code=503, detail="Temporal GNN inference is disabled. Set TEMPORAL_GNN_ENABLED=true to enable it.")
    flows = payload.get("flows")
    if not isinstance(flows, list) or not flows:
        raise HTTPException(status_code=400, detail="'flows' must be a non-empty list.")
    result = predict_temporal(app.state.temporal_model, app.state.temporal_normalization, flows, app.state.device)
    return result
