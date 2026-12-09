"""GET /api/admin/security-events/  - administrators only (Lecture 8: endpoint authorization)."""
from rest_framework import generics, permissions, serializers

from .models import SecurityEvent


class IsAdminRole(permissions.BasePermission):
    message = "Administrator role required."

    def has_permission(self, request, view):
        return request.user.is_authenticated and request.user.is_admin_role


class SecurityEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityEvent
        fields = ["id", "created_at", "event_type", "category", "severity", "username", "ip_address",
                  "path", "details"]


class SecurityEventsAPI(generics.ListAPIView):
    serializer_class = SecurityEventSerializer
    permission_classes = [IsAdminRole]

    def get_queryset(self):
        events = SecurityEvent.objects.all()
        category = self.request.query_params.get("category", "")
        if category in ("security", "audit"):         # allow list; anything else is ignored
            events = events.filter(category=category)
        return events
