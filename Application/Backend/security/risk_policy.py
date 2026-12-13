from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


BASE_SEVERITY = {
    "BENIGN": 0.0,
    "RECONNAISSANCE": 40.0,
    "BRUTE_FORCE": 60.0,
    "WEB_ATTACK": 70.0,
    "DOS": 80.0,
    "LATERAL_MOVEMENT": 90.0,
}


@dataclass(frozen=True)
class RiskDecision:
    attack_type: str
    confidence: float
    gnn_score: float
    behavioral_score: float
    asset_score: float
    context_score: float
    risk_score: float
    decision: str
    reason: str


def _number(flow: Mapping[str, object], *names: str) -> float:
    for name in names:
        value = flow.get(name)
        if value not in (None, ""):
            try:
                return max(float(value), 0.0)
            except (TypeError, ValueError):
                continue
    return 0.0


def _bounded(value: float) -> float:
    return max(0.0, min(100.0, value))


def calculate_behavioral_score(attack_type: str, flow: Mapping[str, object]) -> float:
    packet_rate = _number(flow, "packets_per_sec", "Flow Packets/s", "flow_packets_per_sec")
    byte_rate = _number(flow, "bytes_per_sec", "Flow Bytes/s", "flow_bytes_per_sec")
    unique_ports = _number(flow, "unique_source_ports", "Unique Source Ports", "destination_port_count")
    ssh_connections = _number(flow, "ssh_connections", "SSH Connections")
    http_requests = _number(flow, "http_requests", "HTTP Requests")

    signals = {
        "RECONNAISSANCE": min(unique_ports * 12.0, 100.0),
        "BRUTE_FORCE": min(ssh_connections * 20.0, 100.0),
        "DOS": min(max(packet_rate / 10.0, byte_rate / 100_000.0) * 100.0, 100.0),
        "WEB_ATTACK": min(http_requests * 15.0, 100.0),
        "LATERAL_MOVEMENT": min((ssh_connections * 15.0) + (unique_ports * 5.0), 100.0),
    }
    return _bounded(signals.get(attack_type, 0.0))


def calculate_risk(
    prediction: Mapping[str, object],
    flow: Mapping[str, object],
    *,
    asset_score: float = 30.0,
    context_score: float = 0.0,
) -> RiskDecision:
    attack_type = str(prediction.get("predicted_class", "UNKNOWN")).strip().upper()
    confidence = _number(prediction, "confidence")
    # Model confidence is normally [0, 1], while risk inputs are [0, 100].
    if confidence > 1.0:
        confidence = confidence / 100.0
    confidence = max(0.0, min(1.0, confidence))

    severity = BASE_SEVERITY.get(attack_type, 50.0)
    gnn_score = _bounded(severity * confidence)
    behavioral_score = calculate_behavioral_score(attack_type, flow)
    asset_score = _bounded(asset_score)
    context_score = _bounded(context_score)
    risk_score = _bounded(
        (0.50 * gnn_score)
        + (0.20 * behavioral_score)
        + (0.15 * asset_score)
        + (0.15 * context_score)
    )

    if attack_type == "BENIGN":
        decision = "ALLOW"
    elif risk_score >= 80.0:
        decision = "ISOLATE"
    elif risk_score >= 60.0:
        decision = "RESTRICT"
    elif risk_score >= 30.0:
        decision = "MONITOR"
    else:
        decision = "ALLOW"

    reason = (
        f"{attack_type} confidence={confidence:.1%}; "
        f"GNN={gnn_score:.1f}, behavior={behavioral_score:.1f}, "
        f"asset={asset_score:.1f}, context={context_score:.1f}"
    )
    return RiskDecision(
        attack_type=attack_type,
        confidence=confidence,
        gnn_score=gnn_score,
        behavioral_score=behavioral_score,
        asset_score=asset_score,
        context_score=context_score,
        risk_score=risk_score,
        decision=decision,
        reason=reason,
    )