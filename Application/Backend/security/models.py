from django.db import models
from django.conf import settings
import secrets

def generate_api_key():
    return f"sk_live_{secrets.token_urlsafe(32)}"

class AgentAPIKey(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='api_keys')
    api_key = models.CharField(max_length=255, unique=True, default=generate_api_key)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_active = models.BooleanField(default=True)

    def __str__(self):
        return f"{self.user.email} - {self.api_key[:12]}..."


class SecurityPolicySettings(models.Model):
    auto_isolation_enabled = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Security policy settings"
        verbose_name_plural = "Security policy settings"

    def __str__(self):
        return f"Automatic isolation: {'on' if self.auto_isolation_enabled else 'off'}"


class ThreatAlert(models.Model):
    attack_type = models.CharField(max_length=128)
    source_ip = models.GenericIPAddressField(db_index=True)
    target_ip = models.GenericIPAddressField(db_index=True)
    risk_score = models.FloatField(default=0.0)
    confidence = models.FloatField(default=0.0)
    decision = models.CharField(max_length=16, default="MONITOR")
    decision_reason = models.TextField(blank=True, default="")
    gnn_score = models.FloatField(default=0.0)
    behavioral_score = models.FloatField(default=0.0)
    asset_score = models.FloatField(default=0.0)
    context_score = models.FloatField(default=0.0)
    protocol = models.CharField(max_length=32, blank=True, default="")
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["risk_score"]),
            models.Index(fields=["attack_type", "timestamp"]),
        ]

    def __str__(self):
        return f"{self.attack_type} {self.source_ip} -> {self.target_ip}"


class IsolationCommand(models.Model):
    ACTION_CHOICES = (
        ("isolate", "Isolate"),
        ("release", "Release"),
    )
    STATUS_CHOICES = (
        ("pending", "Pending"),
        ("sent", "Sent"),
        ("completed", "Completed"),
    )

    ip = models.GenericIPAddressField(db_index=True)
    action = models.CharField(max_length=16, choices=ACTION_CHOICES)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="pending", db_index=True)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["ip", "status"]),
        ]

    def __str__(self):
        return f"{self.action} {self.ip} ({self.status})"
