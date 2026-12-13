from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F

try:
    from torch_geometric.data import Data
    from torch_geometric.nn import SAGEConv
except ModuleNotFoundError:
    class Data:
        def __init__(self, **kwargs):
            for key, value in kwargs.items():
                setattr(self, key, value)

        def to(self, device):
            for key, value in list(self.__dict__.items()):
                if torch.is_tensor(value):
                    setattr(self, key, value.to(device))
            return self

    class SAGEConv(nn.Module):
        def __init__(self, in_channels: int, out_channels: int):
            super().__init__()
            self.lin_l = nn.Linear(in_channels, out_channels)
            self.lin_r = nn.Linear(in_channels, out_channels)

        def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
            if edge_index.numel() == 0:
                return self.lin_l(x)
            src, dst = edge_index
            agg = torch.zeros_like(x)
            agg.index_add_(0, dst, x[src])
            deg = torch.bincount(dst, minlength=x.size(0)).clamp(min=1).to(x.dtype).unsqueeze(1)
            agg = agg / deg
            return self.lin_l(x) + self.lin_r(agg)


class ImprovedGraphSAGE(nn.Module):
    def __init__(
        self,
        node_input_dim: int,
        edge_feature_dim: int,
        num_classes: int,
        hidden_dim: int = 128,
        embed_dim: int = 64,
        conv_dropout: float = 0.2,
        mlp_dropout: float = 0.3,
    ):
        super().__init__()
        self.conv_dropout = conv_dropout

        self.conv1 = SAGEConv(node_input_dim, hidden_dim)
        self.bn1 = nn.BatchNorm1d(hidden_dim)
        self.conv2 = SAGEConv(hidden_dim, hidden_dim)
        self.bn2 = nn.BatchNorm1d(hidden_dim)
        self.conv3 = SAGEConv(hidden_dim, hidden_dim)
        self.bn3 = nn.BatchNorm1d(hidden_dim)
        self.conv4 = SAGEConv(hidden_dim, embed_dim)
        self.bn4 = nn.BatchNorm1d(embed_dim)

        self.res_proj = nn.Linear(node_input_dim, hidden_dim, bias=False)

        mlp_in = embed_dim * 2 + edge_feature_dim
        self.edge_classifier = nn.Sequential(
            nn.Linear(mlp_in, hidden_dim * 2),
            nn.ReLU(),
            nn.Dropout(mlp_dropout),
            nn.Linear(hidden_dim * 2, hidden_dim),
            nn.ReLU(),
            nn.Dropout(mlp_dropout),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(mlp_dropout / 2),
            nn.Linear(hidden_dim // 2, num_classes),
        )

    def encode_nodes(self, x: torch.Tensor, mp_edge_index: torch.Tensor) -> torch.Tensor:
        h = F.relu(self.bn1(self.conv1(x, mp_edge_index)))
        h = F.dropout(h, p=self.conv_dropout, training=self.training)
        residual = self.res_proj(x)
        h = F.relu(self.bn2(self.conv2(h, mp_edge_index)) + residual)
        h = F.dropout(h, p=self.conv_dropout, training=self.training)
        h = F.relu(self.bn3(self.conv3(h, mp_edge_index)))
        h = F.dropout(h, p=self.conv_dropout, training=self.training)
        h = F.relu(self.bn4(self.conv4(h, mp_edge_index)))
        return h

    def forward(
        self,
        x: torch.Tensor,
        mp_edge_index: torch.Tensor,
        target_edge_index: torch.Tensor,
        target_edge_attr: torch.Tensor,
    ) -> torch.Tensor:
        z = self.encode_nodes(x, mp_edge_index)
        src, dst = target_edge_index[0], target_edge_index[1]
        edge_in = torch.cat([z[src], target_edge_attr, z[dst]], dim=1)
        return self.edge_classifier(edge_in)
