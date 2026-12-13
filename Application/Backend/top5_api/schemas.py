from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from pydantic import BaseModel, ConfigDict, Field, create_model
from sklearn.preprocessing import LabelEncoder, StandardScaler

from .model import Data


EDGE_FEATURE_NAMES = [
    "Source Port",
    "Destination Port",
    "Protocol",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]


CLASS_NAMES = ["BENIGN", "DDoS", "DoS Hulk", "PortScan"]


def feature_name_to_field_name(name: str) -> str:
    normalized = []
    previous_is_underscore = False
    for character in name.strip().lower():
        if character.isalnum():
            normalized.append(character)
            previous_is_underscore = False
        elif not previous_is_underscore:
            normalized.append("_")
            previous_is_underscore = True
    result = "".join(normalized).strip("_")
    while "__" in result:
        result = result.replace("__", "_")
    return result


class _FlowRequestBase(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")


_flow_fields = {
    feature_name_to_field_name(feature_name): (float, Field(default=0.0, alias=feature_name))
    for feature_name in EDGE_FEATURE_NAMES
}
_flow_fields["source_ip"] = (str, Field(alias="Source IP"))
_flow_fields["destination_ip"] = (str, Field(alias="Destination IP"))

FlowRequest = create_model("FlowRequest", __base__=_FlowRequestBase, **_flow_fields)


class PredictionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    predicted_class: str
    confidence: float
    low_confidence: bool
    actions: List[str]
    all_probs: Dict[str, float]


class HealthResponse(BaseModel):
    status: str
    classes: List[str]
    device: str
    temporal_gnn_enabled: bool = False
    temporal_classes: List[str] = []


@dataclass
class MultiClassBundle:
    data: Data
    scaler: StandardScaler
    label_encoder: LabelEncoder
    edge_feature_names: List[str]
    node_mapping: Dict[str, int]
