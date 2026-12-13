from django.urls import path

from .views import (
    ClearGraphView,
    DashboardSummaryView,
    DeviceIngestionView,
    FlowIngestionView,
    TopologyView,
    TrafficLogIngestionView,
)

urlpatterns = [
    path('devices', DeviceIngestionView.as_view(), name='device-ingestion'),
    path('flows', FlowIngestionView.as_view(), name='flow-ingestion'),
    path('traffic-logs', TrafficLogIngestionView.as_view(), name='traffic-log-ingestion'),
    path('topology', TopologyView.as_view(), name='topology'),
    path('summary', DashboardSummaryView.as_view(), name='dashboard-summary'),
    path('clear', ClearGraphView.as_view(), name='clear-graph'),
]
