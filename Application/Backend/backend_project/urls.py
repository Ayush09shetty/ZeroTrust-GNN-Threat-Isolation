"""
URL configuration for backend_project project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.0/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""

from django.contrib import admin
from django.http import JsonResponse
from django.urls import path, include, re_path
from security.views import AgentAuthView
from network.views import (
    AgentCommandView,
    AgentStatusView,
    DevicesView,
    FlowsView,
    IsolationControlView,
    SecurityAlertsView,
    SuspiciousDevicesView,
)


def health_view(request):
    return JsonResponse({"status": "ok"})

urlpatterns = [
    path("admin/", admin.site.urls),
    re_path(r"^health/?$", health_view, name="health"),
    path("api/auth/", include('authentication.urls')),
    path("api/security/", include('security.urls')),
    path("api/network/", include('network.urls')),

    # Required module APIs
    path("api/devices", DevicesView.as_view(), name="devices-list"),
    path("api/flows", FlowsView.as_view(), name="flows-list"),
    path("api/security/alerts", SecurityAlertsView.as_view(), name="security-alerts"),
    path("api/security/isolate", IsolationControlView.as_view(), name="security-isolate"),
    path("api/security/release", IsolationControlView.as_view(), {"action": "release"}, name="security-release"),
    path("api/security/suspicious-devices", SuspiciousDevicesView.as_view(), name="security-suspicious-devices"),
    path("api/agent/status", AgentStatusView.as_view(), name="agent-status"),

    path("api/agent/auth", AgentAuthView.as_view(), name="agent-auth"),
    path("api/agent/commands", AgentCommandView.as_view(), name="agent-commands"),
    path("api/agent/commands/<int:command_id>/complete", AgentCommandView.as_view(), name="agent-command-complete"),
]
