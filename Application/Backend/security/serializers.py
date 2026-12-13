from rest_framework import serializers

from .models import ThreatAlert, IsolationCommand


class ThreatAlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatAlert
        fields = [
            "id",
            "attack_type",
            "source_ip",
            "target_ip",
            "risk_score",
            "confidence",
            "decision",
            "decision_reason",
            "gnn_score",
            "behavioral_score",
            "asset_score",
            "context_score",
            "protocol",
            "timestamp",
        ]


class IsolationCommandSerializer(serializers.ModelSerializer):
    class Meta:
        model = IsolationCommand
        fields = [
            "id",
            "ip",
            "action",
            "status",
            "created_at",
            "updated_at",
        ]
