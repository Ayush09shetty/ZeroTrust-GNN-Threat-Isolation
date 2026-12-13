from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from inspect import signature
from typing import Dict, List, Tuple
import logging

import joblib
import torch
import torch.nn as nn

from .countermeasure import CountermeasureEngine
from .model import Data, ImprovedGraphSAGE
from .schemas import EDGE_FEATURE_NAMES, MultiClassBundle


logger = logging.getLogger(__name__)


def _build_bootstrap_data(node_input_dim: int, edge_feature_dim: int) -> Data:
    x = torch.zeros((1, node_input_dim), dtype=torch.float32)
    mp_edge_index = torch.tensor([[0], [0]], dtype=torch.long)
    edge_attr = torch.zeros((1, edge_feature_dim), dtype=torch.float32)
    return Data(x=x, mp_edge_index=mp_edge_index, edge_attr=edge_attr)


def load_model_artifacts(model_dir: str) -> Tuple[nn.Module, MultiClassBundle, CountermeasureEngine]:
    model_path = Path(model_dir)
    artifact = torch.load(model_path / "graphsage_top5.pt", map_location="cpu")
    scaler = joblib.load(model_path / "feature_scaler.pkl")
    label_encoder = joblib.load(model_path / "label_encoder.pkl")

    model_config = artifact["model_config"]
    accepted_model_args = set(signature(ImprovedGraphSAGE).parameters)
    filtered_model_config = {key: value for key, value in model_config.items() if key in accepted_model_args}

    model = ImprovedGraphSAGE(**filtered_model_config)
    load_result = model.load_state_dict(artifact["state_dict"], strict=False)
    if load_result.missing_keys or load_result.unexpected_keys:
        logger.warning(
            "Loaded Top5 checkpoint with compatibility gaps; missing=%s unexpected=%s",
            load_result.missing_keys,
            load_result.unexpected_keys,
        )
    model.eval()

    node_input_dim = int(model_config["node_input_dim"])
    edge_feature_dim = int(model_config["edge_feature_dim"])
    data = _build_bootstrap_data(node_input_dim=node_input_dim, edge_feature_dim=edge_feature_dim)
    bundle = MultiClassBundle(
        data=data,
        scaler=scaler,
        label_encoder=label_encoder,
        edge_feature_names=list(artifact.get("edge_feature_names", EDGE_FEATURE_NAMES)),
        node_mapping={},
    )
    cm_engine = CountermeasureEngine()
    return model, bundle, cm_engine


def load_default_model_artifacts() -> Tuple[nn.Module, MultiClassBundle, CountermeasureEngine]:
    project_root = Path(__file__).resolve().parents[3]
    return load_model_artifacts(str(project_root / "Model" / "Top5Model"))
