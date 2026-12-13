from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework_simplejwt.tokens import RefreshToken
from .models import AgentAPIKey

class SecurityPolicySettingsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        settings = SecurityPolicySettings.objects.filter(pk=1).first()
        return Response({
            "auto_isolation_enabled": bool(settings and settings.auto_isolation_enabled),
        })

    def patch(self, request):
        value = request.data.get("auto_isolation_enabled")
        if not isinstance(value, bool):
            return Response(
                {"detail": "auto_isolation_enabled must be a boolean."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        settings, _ = SecurityPolicySettings.objects.get_or_create(pk=1)
        settings.auto_isolation_enabled = value
        settings.save(update_fields=["auto_isolation_enabled", "updated_at"])
        return Response({"auto_isolation_enabled": settings.auto_isolation_enabled})

class APIKeyView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        api_key = AgentAPIKey.objects.filter(user=request.user, is_active=True).first()
        if api_key:
            return Response({"api_key": api_key.api_key})
        return Response({"api_key": None})

class APIKeyGenerateView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        # Invalidate existing queries
        AgentAPIKey.objects.filter(user=request.user, is_active=True).update(is_active=False)
        # Create new
        new_key = AgentAPIKey.objects.create(user=request.user)
        return Response({"api_key": new_key.api_key})

class APIKeyRegenerateView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        AgentAPIKey.objects.filter(user=request.user, is_active=True).update(is_active=False)
        new_key = AgentAPIKey.objects.create(user=request.user)
        return Response({"api_key": new_key.api_key})

class AgentAuthView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        api_key_str = request.data.get('api_key')
        if not api_key_str:
            return Response({"detail": "API key is required."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            agent_key = AgentAPIKey.objects.get(api_key=api_key_str, is_active=True)
            user = agent_key.user
            
            refresh = RefreshToken.for_user(user)
            # You can also add custom claims here if needed
            # refresh['agent_auth'] = True

            return Response({
                "access_token": str(refresh.access_token),
                # Normally access tokens expire in time configured in settings.py SIMPLE_JWT
                "expires_in": 3600 
            })
        except AgentAPIKey.DoesNotExist:
            return Response({"detail": "Invalid or inactive API key."}, status=status.HTTP_401_UNAUTHORIZED)
