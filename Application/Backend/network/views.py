from datetime import timedelta

import requests

from django.conf import settings
from django.db.models import Q
from django.db.utils import ProgrammingError, OperationalError
from django.utils import timezone
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from security.models import IsolationCommand, SecurityPolicySettings, ThreatAlert

from security.risk_policy import calculate_risk

from .models import Device, FlowLog, NetworkTrafficLog
from .neo4j_client import neo4j_client
from .serializers import DeviceSerializer, FlowLogSerializer

# How long (seconds) a single Neo4j transaction may run before being aborted
_TX_TIMEOUT = 4
_MODEL_TIMEOUT = 10


def _no_db_response():
    return Response({"detail": "Graph database unavailable"}, status=503)


def _friendly_device_name(ip: str, hostname: str = "", vendor: str = "") -> str:
    candidate = str(hostname or "").strip()
    vendor_name = str(vendor or "").strip()
    lowered_candidate = candidate.lower()
    lowered_vendor = vendor_name.lower()

    if lowered_candidate in {"gateway", "router", "default gateway"}:
        return "Router"
    if candidate and candidate != ip and lowered_candidate not in {"unknown", "unknown device", "network device"}:
        return candidate
    if any(term in lowered_vendor for term in ("router", "switch", "cisco", "netgear", "tp-link", "ubiquiti")):
        return "Router"
    if any(term in lowered_vendor for term in ("dell", "lenovo", "hewlett", "hp", "asus", "acer", "microsoft")):
        return "Laptop / Desktop"
    if any(term in lowered_vendor for term in ("apple", "samsung", "google", "xiaomi", "oneplus", "motorola")):
        return "Mobile Device"
    if ip.rsplit(".", 1)[-1] in {"1", "254"} and ip.count(".") == 3:
        return "Router"
    if vendor_name:
        return f"{vendor_name} Device"
    return "Network Device"


def _seconds_from_time_range(time_range: str):
    mapping = {
        "15m": 15 * 60,
        "1h": 60 * 60,
        "6h": 6 * 60 * 60,
        "24h": 24 * 60 * 60,
        "7d": 7 * 24 * 60 * 60,
    }
    return mapping.get(time_range)


def _protocol_to_name(protocol_value: str):
    normalized = str(protocol_value or "").strip().upper()
    mapping = {
        "6": "TCP",
        "17": "UDP",
        "1": "ICMP",
        "TCP": "TCP",
        "UDP": "UDP",
        "ICMP": "ICMP",
    }
    return mapping.get(normalized, normalized or "UNKNOWN")


def _protocol_filter_query(protocol: str):
    if not protocol or protocol.lower() == "all":
        return None

    normalized = protocol.strip().upper()
    reverse_map = {
        "TCP": ["TCP", "6"],
        "UDP": ["UDP", "17"],
        "ICMP": ["ICMP", "1"],
    }
    candidates = reverse_map.get(normalized, [normalized])
    return Q(protocol__in=candidates) | Q(protocol__iexact=normalized)


def _flow_to_model_payload(flow: dict) -> dict:
    feature_names = [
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

    payload = {feature_name: flow.get(feature_name, 0.0) for feature_name in feature_names}
    payload["Source IP"] = flow.get("src_ip") or flow.get("source_ip") or "0.0.0.0"
    payload["Destination IP"] = flow.get("dst_ip") or flow.get("destination_ip") or "0.0.0.0"
    payload["Fwd Header Length.1"] = flow.get("Fwd Header Length.1", flow.get("Fwd Header Length", 0.0))
    return payload


def _predict_flow(flow: dict) -> dict | None:
    model_service_url = getattr(settings, "MODEL_SERVICE_URL", "http://127.0.0.1:8001").rstrip("/")
    try:
        response = requests.post(
            f"{model_service_url}/predict",
            json=_flow_to_model_payload(flow),
            timeout=_MODEL_TIMEOUT,
        )
        response.raise_for_status()
        return response.json()
    except Exception:
        return None


def _predict_temporal_window(flows: list[dict]) -> dict | None:
    model_service_url = getattr(settings, "MODEL_SERVICE_URL", "http://127.0.0.1:8001").rstrip("/")
    try:
        response = requests.post(
            f"{model_service_url}/predict-temporal",
            json={"flows": flows},
            timeout=_MODEL_TIMEOUT,
        )
        response.raise_for_status()
        result = response.json()
        return result if result.get("predicted_class") else None
    except Exception:
        return None


class DevicesView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        queryset = Device.objects.all().order_by("-last_seen")
        if not queryset.exists():
            self._seed_from_topology()
            queryset = Device.objects.all().order_by("-last_seen")
        for device in queryset:
            friendly_name = _friendly_device_name(device.ip, device.name, device.vendor)
            if device.name != friendly_name:
                device.name = friendly_name
                device.save(update_fields=["name"])
        return Response({"devices": DeviceSerializer(queryset, many=True).data})

    def _seed_from_topology(self):
        session = neo4j_client.get_session()
        if not session:
            return

        now = timezone.now()
        try:
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for record in tx.run("MATCH (n:Device) RETURN n"):
                        node = record["n"]
                        ip = node.get("ip")
                        if not ip:
                            continue

                        hostname = _friendly_device_name(
                            ip,
                            node.get("hostname") or node.get("name") or "",
                            node.get("vendor") or "",
                        )
                        Device.objects.update_or_create(
                            ip=ip,
                            defaults={
                                "name": hostname,
                                "mac": node.get("mac", ""),
                                "vendor": node.get("vendor", ""),
                                "risk_score": float(node.get("risk_score", 0.0) or 0.0),
                                "status": str(node.get("status", "safe") or "safe"),
                                "last_seen": now,
                            },
                        )
        except Exception:
            return


class FlowsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        queryset = FlowLog.objects.all().order_by("-timestamp")
        # Both ingestion endpoints populate raw logs, while traffic-logs alone
        # does not populate FlowLog. Prefer raw logs so existing graph flows
        # cannot hide newer agent traffic from the Flows page.
        use_raw_logs = NetworkTrafficLog.objects.exclude(src_ip__isnull=True).exclude(dst_ip__isnull=True).exists()

        protocol = request.query_params.get("protocol")
        source_ip = request.query_params.get("source_ip")
        destination_ip = request.query_params.get("destination_ip")
        time_range = request.query_params.get("time_range")
        limit = request.query_params.get("limit")

        seconds = _seconds_from_time_range(time_range) if time_range else None
        cutoff = timezone.now() - timedelta(seconds=seconds) if seconds else None

        try:
            limit_value = max(1, min(int(limit), 5000)) if limit else 1000
        except ValueError:
            limit_value = 1000

        if not use_raw_logs:
            if protocol and protocol.lower() != "all":
                queryset = queryset.filter(protocol__iexact=protocol)
            if source_ip:
                queryset = queryset.filter(src_ip=source_ip)
            if destination_ip:
                queryset = queryset.filter(dst_ip=destination_ip)
            if cutoff:
                queryset = queryset.filter(timestamp__gte=cutoff)
            queryset = queryset[:limit_value]
            return Response({"flows": FlowLogSerializer(queryset, many=True).data})

        raw_queryset = NetworkTrafficLog.objects.exclude(src_ip__isnull=True).exclude(dst_ip__isnull=True).order_by("-created_at")
        protocol_q = _protocol_filter_query(protocol)
        if protocol_q is not None:
            raw_queryset = raw_queryset.filter(protocol_q)
        if source_ip:
            raw_queryset = raw_queryset.filter(src_ip=source_ip)
        if destination_ip:
            raw_queryset = raw_queryset.filter(dst_ip=destination_ip)
        if cutoff:
            raw_queryset = raw_queryset.filter(created_at__gte=cutoff)

        raw_queryset = raw_queryset[:limit_value]
        flows = [
            {
                "id": log.id,
                "src_ip": log.src_ip,
                "dst_ip": log.dst_ip,
                "src_port": log.source_port,
                "dst_port": log.destination_port,
                "protocol": _protocol_to_name(log.protocol),
                "packets": log.packets,
                "bytes": log.bytes,
                "duration": (float(log.flow_duration or 0) / 1_000_000.0),
                "timestamp": timezone.localtime(log.created_at).isoformat(),
            }
            for log in raw_queryset
        ]

        return Response({"flows": flows})


class ClearGraphView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        session = neo4j_client.get_session()
        if not session:
            return _no_db_response()
        try:
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    tx.run("MATCH (n) DETACH DELETE n")
            return Response({"status": "cleared"})
        except Exception as exc:
            return Response({"detail": str(exc)}, status=500)


class DeviceIngestionView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if request.data.get("source") == "mininet":
            from .mininet_topology import ingest
            return ingest(request, "devices")

        devices = request.data.get("devices", [])
        if not devices and isinstance(request.data, dict) and "ip" in request.data:
            devices = [request.data]

        session = neo4j_client.get_session()
        if not session:
            return _no_db_response()

        query = """
        MERGE (d:Device {ip: $ip})
        SET d.hostname = $hostname,
            d.mac = $mac,
            d.vendor = $vendor,
            d.last_seen = timestamp()
        """

        try:
            count = 0
            now = timezone.now()
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for item in devices:
                        ip = item.get("ip")
                        if not ip:
                            continue

                        hostname = _friendly_device_name(
                            ip,
                            item.get("hostname", ""),
                            item.get("vendor", ""),
                        )
                        mac = item.get("mac", "")
                        vendor = item.get("vendor", "")

                        tx.run(query, ip=ip, hostname=hostname, mac=mac, vendor=vendor)

                        Device.objects.update_or_create(
                            ip=ip,
                            defaults={
                                "name": hostname,
                                "mac": mac,
                                "vendor": vendor,
                                "last_seen": now,
                            },
                        )
                        count += 1

            return Response({"status": "success", "processed": count})
        except Exception as exc:
            return Response({"detail": str(exc)}, status=500)


class FlowIngestionView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if request.data.get("source") == "mininet":
            from .mininet_topology import ingest
            return ingest(request, "flows")

        flows = request.data.get("flows", [])
        session = neo4j_client.get_session()
        if not session:
            return _no_db_response()

        query = """
        MERGE (src:Device {ip: $src_ip})
        ON CREATE SET src.hostname = $src_ip, src.last_seen = timestamp()
        MERGE (dst:Device {ip: $dst_ip})
        ON CREATE SET dst.hostname = $dst_ip, dst.last_seen = timestamp()
        MERGE (src)-[r:COMMUNICATES_WITH]->(dst)
        ON CREATE SET r.packet_count = $packet_count, r.protocol = $protocol,
                      r.first_seen = timestamp(), r.last_seen = timestamp()
        ON MATCH  SET r.packet_count = r.packet_count + $packet_count,
                      r.last_seen = timestamp()
        """

        try:
            count = 0
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for flow in flows:
                        src_ip = flow.get("src_ip")
                        dst_ip = flow.get("dst_ip")
                        if not src_ip or not dst_ip:
                            continue

                        tx.run(
                            query,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            protocol=flow.get("protocol", "Unknown"),
                            packet_count=flow.get("packets", 0),
                        )
                        count += 1
            return Response({"status": "success", "processed": count})
        except Exception as exc:
            return Response({"detail": str(exc)}, status=500)


class TrafficLogIngestionView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        flows = request.data.get("flows", [])
        if isinstance(flows, dict):
            flows = [flows]

        if not isinstance(flows, list):
            return Response({"detail": "'flows' must be a list"}, status=status.HTTP_400_BAD_REQUEST)

        def _int_or_none(value):
            if value is None or value == "":
                return None
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        def _float_or_default(value, default=0.0):
            if value is None or value == "":
                return default
            try:
                return float(value)
            except (TypeError, ValueError):
                return default

        network_logs = []
        flow_logs = []

        for flow in flows:
            if not isinstance(flow, dict):
                continue

            src_ip = flow.get("src_ip") or flow.get("Source IP")
            dst_ip = flow.get("dst_ip") or flow.get("Destination IP")
            protocol = str(flow.get("protocol") or flow.get("Protocol") or "")

            source_port = _int_or_none(flow.get("source_port", flow.get("Source Port")))
            destination_port = _int_or_none(flow.get("destination_port", flow.get("Destination Port")))
            flow_duration = _int_or_none(flow.get("flow_duration", flow.get("Flow Duration")))
            packets = _int_or_none(flow.get("packets")) or 0
            bytes_count = _int_or_none(flow.get("bytes")) or 0

            features = {
                key: value
                for key, value in flow.items()
                if key not in {"src_ip", "dst_ip", "Source IP", "Destination IP"}
            }

            network_logs.append(
                NetworkTrafficLog(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=protocol,
                    source_port=source_port,
                    destination_port=destination_port,
                    flow_duration=flow_duration,
                    packets=packets,
                    bytes=bytes_count,
                    features=features,
                    raw_record=flow,
                )
            )

            if src_ip and dst_ip:
                duration_seconds = _float_or_default(flow.get("duration"))
                if duration_seconds <= 0 and flow_duration:
                    duration_seconds = float(flow_duration) / 1_000_000.0

                flow_logs.append(
                    FlowLog(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=source_port,
                        dst_port=destination_port,
                        protocol=protocol or "UNKNOWN",
                        packets=packets,
                        bytes=bytes_count,
                        duration=duration_seconds,
                    )
                )

        if not network_logs:
            return Response({"status": "success", "processed": 0})

        NetworkTrafficLog.objects.bulk_create(network_logs, batch_size=1000)
        if flow_logs:
            FlowLog.objects.bulk_create(flow_logs, batch_size=1000)

        return Response({"status": "success", "processed": len(network_logs)}, status=status.HTTP_201_CREATED)


class TopologyView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        from .mininet_topology import read_topology
        mininet_response = read_topology(request)
        if mininet_response is not None:
            return mininet_response

        session = neo4j_client.get_session()
        if not session:
            return Response({"nodes": [{"id": "mock_1", "name": "No Neo4j Connection"}], "links": []})

        try:
            nodes = []
            links = []
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for record in tx.run("MATCH (n:Device) RETURN n"):
                        node = record["n"]
                        ip = node.get("ip")
                        hostname = node.get("hostname", ip)

                        node_type = "pc"
                        lowered = (hostname or "").lower()
                        if lowered.startswith("router") or (ip and ip.endswith(".1")):
                            node_type = "router"
                        elif "switch" in lowered:
                            node_type = "switch"
                        elif "server" in lowered:
                            node_type = "server"

                        nodes.append(
                            {
                                "id": ip,
                                "name": hostname,
                                "type": node_type,
                                "val": 8 if node_type == "pc" else 15,
                            }
                        )

                    for record in tx.run(
                        "MATCH (src)-[r:COMMUNICATES_WITH]->(dst) RETURN src.ip AS src, dst.ip AS dst"
                    ):
                        links.append({"source": record["src"], "target": record["dst"]})

            return Response({"nodes": nodes, "links": links})
        except Exception as exc:
            return Response({"detail": str(exc)}, status=500)


class DashboardSummaryView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        session = neo4j_client.get_session()
        if not session:
            topology = {"nodes": 0, "links": 0}
        else:
            try:
                with session:
                    with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                        node_record = tx.run("MATCH (n:Device) RETURN count(n) AS count").single()
                        link_record = tx.run("MATCH (:Device)-[r:COMMUNICATES_WITH]->(:Device) RETURN count(r) AS count").single()
                        topology = {
                            "nodes": int(node_record["count"]) if node_record else 0,
                            "links": int(link_record["count"]) if link_record else 0,
                        }
            except Exception:
                topology = {"nodes": 0, "links": 0}

        log_qs = NetworkTrafficLog.objects.all().order_by("-created_at")
        total_logs = log_qs.count()
        recent_logs = [
            {
                "id": log.id,
                "src_ip": log.src_ip,
                "dst_ip": log.dst_ip,
                "protocol": log.protocol,
                "packets": log.packets,
                "bytes": log.bytes,
                "created_at": timezone.localtime(log.created_at).isoformat(),
            }
            for log in log_qs[:5]
        ]

        return Response(
            {
                "generated_at": timezone.now().isoformat(),
                "topology": topology,
                "traffic": {
                    "total_logs": total_logs,
                },
                "recent_activity": recent_logs,
            }
        )


class AgentStatusView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        try:
            heartbeat_window_seconds = 300
            latest_device = Device.objects.order_by("-last_seen").first()
            latest_flow = FlowLog.objects.order_by("-timestamp").first()
            latest_network_log = NetworkTrafficLog.objects.order_by("-created_at").first()

            heartbeat_candidates = [
                latest_device.last_seen if latest_device else None,
                latest_flow.timestamp if latest_flow else None,
                latest_network_log.created_at if latest_network_log else None,
            ]
            heartbeat_candidates = [value for value in heartbeat_candidates if value is not None]

            last_heartbeat = max(heartbeat_candidates) if heartbeat_candidates else None
            if last_heartbeat and (timezone.now() - last_heartbeat) <= timedelta(seconds=heartbeat_window_seconds):
                agent_status = "running"
            else:
                agent_status = "stopped"

            interface_name = "not_reported"
            if latest_network_log and isinstance(latest_network_log.features, dict):
                interface_name = str(latest_network_log.features.get("interface", "not_reported"))

            if not interface_name or interface_name.lower() in ("not_reported", "unknown", "none"):
                try:
                    from scapy.all import conf
                    interface_name = getattr(conf.iface, "name", None) or getattr(conf.iface, "description", None) or "Wi-Fi"
                except Exception:
                    try:
                        import psutil
                        for name, addrs in psutil.net_if_addrs().items():
                            if any(getattr(a, "address", "").startswith("192.168.") or getattr(a, "address", "").startswith("10.") for a in addrs):
                                interface_name = name
                                break
                        else:
                            interface_name = "Wi-Fi"
                    except Exception:
                        interface_name = "Wi-Fi"

            flow_log_count = FlowLog.objects.count()
            raw_flow_count = NetworkTrafficLog.objects.count()

            return Response(
                {
                    "agent_status": agent_status,
                    "backend_connection": "connected",
                    "monitoring_interface": interface_name,
                    "devices_detected": Device.objects.count(),
                    "flows_sent": max(flow_log_count, raw_flow_count),
                    "last_heartbeat": timezone.localtime(last_heartbeat).isoformat() if last_heartbeat else None,
                }
            )
        except (ProgrammingError, OperationalError):
            return Response(
                {
                    "agent_status": "stopped",
                    "backend_connection": "connected",
                    "monitoring_interface": "unknown",
                    "devices_detected": 0,
                    "flows_sent": 0,
                    "last_heartbeat": None,
                }
            )


class AgentCommandView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        pending_commands = list(IsolationCommand.objects.filter(status="pending").order_by("created_at")[:100])
        payload = [
            {
                "id": command.id,
                "action": command.action,
                "ip": str(command.ip),
            }
            for command in pending_commands
        ]

        if pending_commands:
            IsolationCommand.objects.filter(id__in=[command.id for command in pending_commands]).update(status="sent")

        return Response(payload)


class SecurityAlertsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        queryset = ThreatAlert.objects.all().order_by("-timestamp")

        min_risk = request.query_params.get("min_risk")
        if min_risk:
            try:
                queryset = queryset.filter(risk_score__gte=float(min_risk))
            except ValueError:
                pass

        attack_type = request.query_params.get("attack_type")
        if attack_type:
            queryset = queryset.filter(attack_type__iexact=attack_type)

        data = [
            {
                "id": alert.id,
                "attack_type": alert.attack_type,
                "source_ip": str(alert.source_ip),
                "target_ip": str(alert.target_ip),
                "risk_score": alert.risk_score,
                "confidence": alert.confidence,
                "decision": alert.decision,
                "decision_reason": alert.decision_reason,
                "gnn_score": alert.gnn_score,
                "behavioral_score": alert.behavioral_score,
                "asset_score": alert.asset_score,
                "context_score": alert.context_score,
                "protocol": alert.protocol,
                "timestamp": timezone.localtime(alert.timestamp).isoformat(),
            }
            for alert in queryset[:1000]
        ]

        return Response({"alerts": data})


class IsolationControlView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, action=None):
        ip = request.data.get("ip")
        action = action or request.data.get("action", "isolate")
        if not ip:
            return Response({"detail": "'ip' is required"}, status=status.HTTP_400_BAD_REQUEST)
        if action not in {"isolate", "release"}:
            return Response({"detail": "Invalid action"}, status=status.HTTP_400_BAD_REQUEST)

        existing_command = IsolationCommand.objects.filter(
            ip=ip,
            action=action,
            status__in=["pending", "sent"],
        ).first()
        if existing_command is None:
            IsolationCommand.objects.create(ip=ip, action=action, requested_by=request.user)

        if action == "isolate":
            Device.objects.filter(ip=ip).update(status="isolated")
            message = "Device isolation initiated"
        else:
            Device.objects.filter(ip=ip).update(status="safe")
            message = "Device release initiated"

        return Response({"message": message})


class SuspiciousDevicesView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        queryset = Device.objects.filter(status__in=["suspicious", "isolated"]).order_by("-last_seen")
        return Response({"devices": DeviceSerializer(queryset, many=True).data})
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import AllowAny
from django.utils import timezone
from .neo4j_client import neo4j_client
from .models import NetworkTrafficLog

# How long (seconds) a single Neo4j transaction may run before being aborted
_TX_TIMEOUT = 4


def _no_db_response():
    return Response({"detail": "Graph database unavailable"}, status=503)


class ClearGraphView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        """Wipe all nodes and relationships from Neo4j for a fresh scan."""
        session = neo4j_client.get_session()
        if not session:
            return _no_db_response()
        try:
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    tx.run("MATCH (n) DETACH DELETE n")
            return Response({"status": "cleared"})
        except Exception as e:
            return Response({"detail": str(e)}, status=500)


class DeviceIngestionView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        if request.data.get("source") == "mininet":
            from .mininet_topology import ingest
            return ingest(request, "devices")

        devices = request.data.get('devices', [])
        if not devices and isinstance(request.data, dict) and 'ip' in request.data:
            devices = [request.data]

        session = neo4j_client.get_session()
        if not session:
            return _no_db_response()

        query = """
        MERGE (d:Device {ip: $ip})
        SET d.hostname = $hostname,
            d.mac     = $mac,
            d.vendor  = $vendor,
            d.last_seen = timestamp()
        """

        try:
            count = 0
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for device in devices:
                        ip = device.get('ip')
                        if not ip:
                            continue
                        tx.run(query,
                               ip=ip,
                               hostname=device.get('hostname', 'Unknown'),
                               mac=device.get('mac', ''),
                               vendor=device.get('vendor', ''))
                        count += 1
            return Response({"status": "success", "processed": count})
        except Exception as e:
            return Response({"detail": str(e)}, status=500)


class FlowIngestionView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        if request.data.get("source") == "mininet":
            from .mininet_topology import ingest
            return ingest(request, "flows")

        # This endpoint is reserved for topology edges from device discovery.
        flows = request.data.get('flows', [])
        session = neo4j_client.get_session()
        if not session:
            return _no_db_response()

        query = """
        MERGE (src:Device {ip: $src_ip})
        ON CREATE SET src.hostname = $src_ip, src.last_seen = timestamp()
        MERGE (dst:Device {ip: $dst_ip})
        ON CREATE SET dst.hostname = $dst_ip, dst.last_seen = timestamp()
        MERGE (src)-[r:COMMUNICATES_WITH]->(dst)
        ON CREATE SET r.packet_count = $packet_count, r.protocol = $protocol,
                      r.first_seen = timestamp(), r.last_seen = timestamp()
        ON MATCH  SET r.packet_count = r.packet_count + $packet_count,
                      r.last_seen = timestamp()
        """

        try:
            count = 0
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for flow in flows:
                        src_ip = flow.get('src_ip')
                        dst_ip = flow.get('dst_ip')
                        if not src_ip or not dst_ip:
                            continue
                        tx.run(query,
                               src_ip=src_ip,
                               dst_ip=dst_ip,
                               protocol=flow.get('protocol', 'Unknown'),
                               packet_count=flow.get('packets', 0))
                        count += 1
            return Response({"status": "success", "processed": count})
        except Exception as e:
            return Response({"detail": str(e)}, status=500)


class TrafficLogIngestionView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        flows = request.data.get("flows", [])
        if isinstance(flows, dict):
            flows = [flows]

        if not isinstance(flows, list):
            return Response({"detail": "'flows' must be a list"}, status=status.HTTP_400_BAD_REQUEST)

        def _int_or_none(value):
            if value is None or value == "":
                return None
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        logs = []
        for flow in flows:
            if not isinstance(flow, dict):
                continue

            src_ip = flow.get("src_ip") or flow.get("Source IP")
            dst_ip = flow.get("dst_ip") or flow.get("Destination IP")
            protocol = str(flow.get("protocol") or flow.get("Protocol") or "")

            source_port = _int_or_none(flow.get("source_port", flow.get("Source Port")))
            destination_port = _int_or_none(flow.get("destination_port", flow.get("Destination Port")))
            flow_duration = _int_or_none(flow.get("flow_duration", flow.get("Flow Duration")))
            packets = _int_or_none(flow.get("packets")) or 0
            bytes_count = _int_or_none(flow.get("bytes")) or 0

            features = {
                k: v
                for k, v in flow.items()
                if k not in {"src_ip", "dst_ip", "Source IP", "Destination IP"}
            }

            logs.append(
                NetworkTrafficLog(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=protocol,
                    source_port=source_port,
                    destination_port=destination_port,
                    flow_duration=flow_duration,
                    packets=packets,
                    bytes=bytes_count,
                    features=features,
                    raw_record=flow,
                )
            )

        if not logs:
            return Response({"status": "success", "processed": 0})

        NetworkTrafficLog.objects.bulk_create(logs, batch_size=1000)

        predicted_alerts = 0
        temporal_prediction = None
        if getattr(settings, "TEMPORAL_GNN_LIVE", False):
            temporal_prediction = _predict_temporal_window(
                [flow for flow in flows if isinstance(flow, dict)]
            )

        for flow in flows:
            if not isinstance(flow, dict):
                continue

            prediction = temporal_prediction if temporal_prediction is not None else _predict_flow(flow)
            if not prediction:
                continue

            predicted_class = str(prediction.get("predicted_class", "")).strip() or "UNKNOWN"
            confidence = float(prediction.get("confidence", 0.0) or 0.0)
            low_confidence = bool(prediction.get("low_confidence", False))
            src_ip = flow.get("src_ip") or flow.get("Source IP")
            dst_ip = flow.get("dst_ip") or flow.get("Destination IP")

            if not src_ip or not dst_ip:
                continue

            source_device, _ = Device.objects.get_or_create(
                ip=src_ip,
                defaults={"status": "safe"},
            )
            Device.objects.get_or_create(
                ip=dst_ip,
                defaults={"status": "safe"},
            )

            if predicted_class.upper() != "BENIGN" and not low_confidence:
                risk = calculate_risk(prediction, flow)
                ThreatAlert.objects.create(
                    attack_type=predicted_class,
                    source_ip=src_ip,
                    target_ip=dst_ip,
                    risk_score=risk.risk_score / 100.0,
                    confidence=risk.confidence,
                    decision=risk.decision,
                    decision_reason=risk.reason,
                    gnn_score=risk.gnn_score,
                    behavioral_score=risk.behavioral_score,
                    asset_score=risk.asset_score,
                    context_score=risk.context_score,
                    protocol=str(flow.get("protocol") or flow.get("Protocol") or ""),
                )
                if source_device.status != "isolated":
                    source_device.status = "suspicious"
                source_device.risk_score = max(source_device.risk_score, confidence)
                source_device.save(update_fields=["status", "risk_score", "last_seen"])
                predicted_alerts += 1

                policy_settings = SecurityPolicySettings.objects.filter(pk=1).first()
                if risk.decision == "ISOLATE" and policy_settings and policy_settings.auto_isolation_enabled:
                    command_exists = IsolationCommand.objects.filter(
                        ip=src_ip,
                        action="isolate",
                        status__in=["pending", "sent"],
                    ).exists()
                    if not command_exists:
                        IsolationCommand.objects.create(
                            ip=src_ip,
                            action="isolate",
                            requested_by=request.user if request.user.is_authenticated else None,
                        )

        return Response(
            {"status": "success", "processed": len(logs), "predicted_alerts": predicted_alerts},
            status=status.HTTP_201_CREATED,
        )


class TopologyView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        from .mininet_topology import read_topology
        mininet_response = read_topology(request)
        if mininet_response is not None:
            return mininet_response

        session = neo4j_client.get_session()
        if not session:
            # Graceful fallback mock if Neo4j is down
            return Response({"nodes": [{"id": "mock_1", "name": "No Neo4j Connection"}], "links": []})

        try:
            nodes = []
            links = []
            with session:
                with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                    for record in tx.run("MATCH (n:Device) RETURN n"):
                        node = record["n"]
                        ip       = node.get("ip")
                        hostname = node.get("hostname", ip)

                        node_type = 'pc'
                        if hostname.lower().startswith('router') or (ip and ip.endswith('.1')):
                            node_type = 'router'
                        elif 'switch' in hostname.lower():
                            node_type = 'switch'
                        elif 'server' in hostname.lower():
                            node_type = 'server'

                        nodes.append({
                            "id":   ip,
                            "name": hostname,
                            "type": node_type,
                            "val":  8 if node_type == 'pc' else 15,
                        })

                    for record in tx.run(
                        "MATCH (src)-[r:COMMUNICATES_WITH]->(dst) RETURN src.ip AS src, dst.ip AS dst"
                    ):
                        links.append({"source": record["src"], "target": record["dst"]})

            return Response({"nodes": nodes, "links": links})
        except Exception as e:
            return Response({"detail": str(e)}, status=500)


class DashboardSummaryView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        session = neo4j_client.get_session()
        if not session:
            topology = {"nodes": 0, "links": 0}
        else:
            try:
                with session:
                    with session.begin_transaction(timeout=_TX_TIMEOUT) as tx:
                        node_record = tx.run("MATCH (n:Device) RETURN count(n) AS count").single()
                        link_record = tx.run("MATCH (:Device)-[r:COMMUNICATES_WITH]->(:Device) RETURN count(r) AS count").single()
                        topology = {
                            "nodes": int(node_record["count"]) if node_record else 0,
                            "links": int(link_record["count"]) if link_record else 0,
                        }
            except Exception:
                topology = {"nodes": 0, "links": 0}

        log_qs = NetworkTrafficLog.objects.all().order_by("-created_at")
        total_logs = log_qs.count()
        recent_logs = []
        for log in log_qs[:5]:
            recent_logs.append({
                "id": log.id,
                "src_ip": log.src_ip,
                "dst_ip": log.dst_ip,
                "protocol": log.protocol,
                "packets": log.packets,
                "bytes": log.bytes,
                "created_at": timezone.localtime(log.created_at).isoformat(),
            })

        return Response({
            "generated_at": timezone.now().isoformat(),
            "topology": topology,
            "traffic": {
                "total_logs": total_logs,
            },
            "recent_activity": recent_logs,
        })


class AgentCommandView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        pending_commands = list(IsolationCommand.objects.filter(status="pending").order_by("created_at")[:100])
        payload = [
            {"id": command.id, "action": command.action, "ip": str(command.ip)}
            for command in pending_commands
        ]
        if pending_commands:
            IsolationCommand.objects.filter(id__in=[command.id for command in pending_commands]).update(status="sent")
        return Response(payload)

    def post(self, request, command_id=None):
        command = IsolationCommand.objects.filter(id=command_id).first()
        if command is None:
            return Response({"detail": "Command not found"}, status=status.HTTP_404_NOT_FOUND)
        command.status = "completed" if request.data.get("completed", True) else "pending"
        command.save(update_fields=["status", "updated_at"])
        return Response({"status": command.status})

