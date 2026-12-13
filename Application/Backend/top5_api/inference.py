from __future__ import annotations

import math
from typing import Dict, List, Optional

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from .countermeasure import CONFIDENCE_THRESHOLD, CountermeasureEngine
from .schemas import MultiClassBundle


def infer_flow(
    flow: dict,
    model: nn.Module,
    bundle: MultiClassBundle,
    device: torch.device,
    confidence_threshold: float = CONFIDENCE_THRESHOLD,
    countermeasure_engine: Optional[CountermeasureEngine] = None,
) -> dict:
    model.eval()

    feature_values = []
    for feature_name in bundle.edge_feature_names:
        value = flow.get(feature_name, 0.0)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.0
        if not math.isfinite(value):
            value = 0.0
        feature_values.append(value)

    raw_features = np.array([feature_values], dtype=np.float64)
    scaled_features = bundle.scaler.transform(raw_features).astype(np.float32)
    edge_attr = torch.tensor(scaled_features, dtype=torch.float32, device=device)

    src_ip = str(flow.get("Source IP", flow.get("source_ip", "")))
    dst_ip = str(flow.get("Destination IP", flow.get("destination_ip", "")))
    src_idx = bundle.node_mapping.get(src_ip, 0)
    dst_idx = bundle.node_mapping.get(dst_ip, 0)
    edge_index = torch.tensor([[src_idx], [dst_idx]], dtype=torch.long, device=device)

    with torch.no_grad():
        logits = model(
            bundle.data.x.to(device),
            bundle.data.mp_edge_index.to(device),
            edge_index,
            edge_attr,
        )
        probabilities = F.softmax(logits, dim=1)[0].cpu().numpy()

    predicted_index = int(np.argmax(probabilities))
    confidence = float(probabilities[predicted_index])
    predicted_class = bundle.label_encoder.inverse_transform([predicted_index])[0]
    low_confidence = confidence < confidence_threshold
    effective_class = "NaN" if low_confidence else predicted_class

    actions: List[str] = []
    if countermeasure_engine is not None:
        actions = countermeasure_engine.get_actions(effective_class, src_ip, dst_ip)
        if low_confidence:
            actions.insert(0, f"LOW-CONFIDENCE ({confidence:.2%}) - treating as unknown")

    return {
        "predicted_class": predicted_class,
        "confidence": confidence,
        "low_confidence": low_confidence,
        "actions": actions,
        "all_probs": {
            bundle.label_encoder.classes_[index]: float(probabilities[index])
            for index in range(len(bundle.label_encoder.classes_))
        },
    }
