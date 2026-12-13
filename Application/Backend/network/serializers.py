from rest_framework import serializers

from .models import Device, FlowLog, NetworkTrafficLog


class DeviceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Device
        fields = [
            "id",
            "name",
            "ip",
            "mac",
            "vendor",
            "risk_score",
            "status",
            "last_seen",
        ]


class FlowLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = FlowLog
        fields = [
            "id",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "packets",
            "bytes",
            "duration",
            "timestamp",
        ]


class NetworkTrafficLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = NetworkTrafficLog
        fields = [
            "id",
            "src_ip",
            "dst_ip",
            "source_port",
            "destination_port",
            "protocol",
            "packets",
            "bytes",
            "flow_duration",
            "created_at",
            "features",
            "raw_record",
        ]
