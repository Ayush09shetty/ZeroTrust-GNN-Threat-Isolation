from django.urls import path
from .views import APIKeyView, APIKeyGenerateView, APIKeyRegenerateView, SecurityPolicySettingsView

urlpatterns = [
    path('api-key/', APIKeyView.as_view(), name='api-key'),
    path('generate-api-key/', APIKeyGenerateView.as_view(), name='generate-api-key'),
    path('regenerate-api-key/', APIKeyRegenerateView.as_view(), name='regenerate-api-key'),
    path('policy-settings/', SecurityPolicySettingsView.as_view(), name='policy-settings'),
]
