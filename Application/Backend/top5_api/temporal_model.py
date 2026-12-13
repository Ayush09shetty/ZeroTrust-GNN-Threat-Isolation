from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.nn import functional as F
from torch_geometric.data import Data
from torch_geometric.nn import MessagePassing


CLASS_NAMES = [
    "BENIGN",
    "RECONNAISSANCE",
    "BRUTE_FORCE",
    "DOS",
    "WEB_ATTACK",
    "LATERAL_MOVEMENT",
]

EDGE_FEATURES = [
    "source_port", "destination_port", "flow_duration", "total_packets", "total_bytes",
    "forward_packets", "backward_packets", "forward_bytes", "backward_bytes",
    "packets_per_sec", "bytes_per_sec", "tcp_syn", "tcp_ack", "tcp_fin",
    "icmp_requests", "icmp_replies", "http_requests", "http_get_requests",
    "http_unique_methods", "avg_uri_length", "max_uri_length", "ssh_connections",
    "unique_source_ports",
]

NODE_FEATURE_COUNT = 9
HIDDEN_DIM = 64


class EdgeAwareConv(MessagePassing):
    def __init__(self, node_in: int, edge_in: int, hidden_dim: int):
        super().__init__(aggr="mean")
        self.message_network = nn.Sequential(
            nn.Linear(node_in * 2 + edge_in, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim), nn.ReLU(),
        )
        self.update_network = nn.Sequential(
            nn.Linear(node_in + hidden_dim, hidden_dim), nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
        )

    def forward(self, x, edge_index, edge_attr):
        messages = self.propagate(edge_index, x=x, edge_attr=edge_attr)
        return self.update_network(torch.cat([x, messages], dim=1))

    def message(self, x_i, x_j, edge_attr):
        return self.message_network(torch.cat([x_i, x_j, edge_attr], dim=1))


class TemporalGNN(nn.Module):
    def __init__(self, node_dim: int, edge_dim: int):
        super().__init__()
        self.input_projection = nn.Linear(node_dim, HIDDEN_DIM)
        self.convs = nn.ModuleList([
            EdgeAwareConv(HIDDEN_DIM, edge_dim, HIDDEN_DIM),
            EdgeAwareConv(HIDDEN_DIM, edge_dim, HIDDEN_DIM),
        ])
        self.norms = nn.ModuleList([nn.LayerNorm(HIDDEN_DIM), nn.LayerNorm(HIDDEN_DIM)])
        self.classifier = nn.Sequential(
            nn.Linear(HIDDEN_DIM, HIDDEN_DIM), nn.ReLU(), nn.Dropout(0.30),
            nn.Linear(HIDDEN_DIM, len(CLASS_NAMES)),
        )

    def forward(self, data: Data):
        x = self.input_projection(data.x.float())
        for conv, norm in zip(self.convs, self.norms):
            residual = x
            x = F.dropout(F.relu(norm(conv(x, data.edge_index, data.edge_attr.float()))), p=0.30, training=self.training)
            x = x + residual
        pooled = (x.mean(dim=0) + x.max(dim=0).values) / 2
        return self.classifier(pooled.unsqueeze(0))


def _value(flow: dict[str, Any], name: str, *aliases: str) -> float:
    for key in (name, *aliases):
        value = flow.get(key)
        if value not in (None, ""):
            try:
                return float(value)
            except (TypeError, ValueError):
                pass
    return 0.0


def flow_to_features(flow: dict[str, Any]) -> dict[str, float | str]:
    source_port = _value(flow, "source_port", "Source Port")
    destination_port = _value(flow, "destination_port", "Destination Port")
    packets = _value(flow, "packets", "total_packets", "Total Packets")
    bytes_count = _value(flow, "bytes", "total_bytes", "Total Bytes")
    forward_packets = _value(flow, "forward_packets", "Total Fwd Packets")
    backward_packets = _value(flow, "backward_packets", "Total Backward Packets")
    forward_bytes = _value(flow, "forward_bytes", "Total Length of Fwd Packets")
    backward_bytes = _value(flow, "backward_bytes", "Total Length of Bwd Packets")
    duration = _value(flow, "flow_duration", "Flow Duration")
    duration_seconds = duration / 1_000_000 if duration > 1000 else duration
    protocol = str(flow.get("protocol", flow.get("Protocol", "UNKNOWN")))
    protocol_number = _value(flow, "protocol_number", "Protocol")
    protocol = {"1": "ICMP", "6": "TCP", "17": "UDP"}.get(protocol.upper(), protocol.upper())
    return {
        "source_ip": str(flow.get("src_ip", flow.get("Source IP", ""))),
        "destination_ip": str(flow.get("dst_ip", flow.get("Destination IP", ""))),
        "source_port": source_port,
        "destination_port": destination_port,
        "flow_duration": duration,
        "total_packets": packets or forward_packets + backward_packets,
        "total_bytes": bytes_count or forward_bytes + backward_bytes,
        "forward_packets": forward_packets,
        "backward_packets": backward_packets,
        "forward_bytes": forward_bytes,
        "backward_bytes": backward_bytes,
        "packets_per_sec": _value(flow, "packets_per_sec", "Flow Packets/s") or (packets / duration_seconds if duration_seconds else 0),
        "bytes_per_sec": _value(flow, "bytes_per_sec", "Flow Bytes/s") or (bytes_count / duration_seconds if duration_seconds else 0),
        "tcp_syn": _value(flow, "tcp_syn", "SYN Flag Count"),
        "tcp_ack": _value(flow, "tcp_ack", "ACK Flag Count"),
        "tcp_fin": _value(flow, "tcp_fin", "FIN Flag Count"),
        "icmp_requests": _value(flow, "icmp_requests"),
        "icmp_replies": _value(flow, "icmp_replies"),
        "http_requests": _value(flow, "http_requests"),
        "http_get_requests": _value(flow, "http_get_requests"),
        "http_unique_methods": _value(flow, "http_unique_methods"),
        "avg_uri_length": _value(flow, "avg_uri_length"),
        "max_uri_length": _value(flow, "max_uri_length"),
        "ssh_connections": _value(flow, "ssh_connections") or float(destination_port == 22),
        "unique_source_ports": _value(flow, "unique_source_ports") or source_port,
        "protocol": protocol,
        "protocol_number": protocol_number,
    }


def build_graph(flows: list[dict[str, Any]]) -> Data:
    rows = [flow_to_features(flow) for flow in flows]
    rows = [row for row in rows if row["source_ip"] and row["destination_ip"]]
    if not rows:
        raise ValueError("At least one flow with source and destination IPs is required.")
    nodes = sorted({str(row["source_ip"]) for row in rows} | {str(row["destination_ip"]) for row in rows})
    node_ids = {node: index for index, node in enumerate(nodes)}
    node_features = []
    for node in nodes:
        outgoing = [row for row in rows if row["source_ip"] == node]
        incoming = [row for row in rows if row["destination_ip"] == node]
        connections = len(outgoing) + len(incoming)
        node_features.append([
            connections, len(incoming), len(outgoing),
            sum(row["total_packets"] for row in outgoing + incoming),
            sum(row["total_bytes"] for row in outgoing + incoming),
            connections,
            len({row["destination_ip"] for row in outgoing}),
            len({row["source_ip"] for row in incoming}),
            len({row["destination_port"] for row in outgoing + incoming}),
        ])
    edge_index = [[node_ids[row["source_ip"]], node_ids[row["destination_ip"]]] for row in rows]
    edge_attr = np.asarray([[float(row[name]) for name in EDGE_FEATURES] for row in rows], dtype=np.float32)
    edge_attr[:, 9:11] = np.log1p(np.maximum(edge_attr[:, 9:11], 0))
    return Data(
        x=torch.tensor(node_features, dtype=torch.float32),
        edge_index=torch.tensor(edge_index, dtype=torch.long).t().contiguous(),
        edge_attr=torch.tensor(edge_attr, dtype=torch.float32),
    )


def load_temporal_model(model_path: str | Path, normalization_path: str | Path, device: torch.device):
    checkpoint = torch.load(model_path, map_location=device, weights_only=False)
    normalization = torch.load(normalization_path, map_location="cpu", weights_only=False)
    model = TemporalGNN(int(checkpoint["node_dim"]), int(checkpoint["edge_dim"]))
    model.load_state_dict(checkpoint["model_state_dict"])
    model.to(device).eval()
    return model, normalization


def predict_temporal(model, normalization: dict[str, torch.Tensor], flows: list[dict[str, Any]], device: torch.device) -> dict[str, Any]:
    graph = build_graph(flows)
    graph.x = (graph.x - normalization["node_mean"]) / normalization["node_std"]
    graph.edge_attr = (graph.edge_attr - normalization["edge_mean"]) / normalization["edge_std"]
    graph = graph.to(device)
    with torch.no_grad():
        probabilities = torch.softmax(model(graph), dim=1)[0].cpu().numpy()
    index = int(np.argmax(probabilities))
    return {
        "predicted_class": CLASS_NAMES[index],
        "confidence": float(probabilities[index]),
        "low_confidence": float(probabilities[index]) < 0.65,
        "all_probs": {name: float(probabilities[i]) for i, name in enumerate(CLASS_NAMES)},
        "nodes": graph.num_nodes,
        "edges": graph.num_edges,
    }