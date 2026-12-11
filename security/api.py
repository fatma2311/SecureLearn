"""
GET /api/admin/security-events/  - administrators only (Lecture 8: endpoint authorization).

?category= filter policy (M2-L8-15):
    missing or empty   -> all events
    security / audit   -> only that category
    anything else      -> HTTP 400 (it used to be ignored silently, returning every event)
"""
from rest_framework import generics, permissions, serializers
from rest_framework.exceptions import ValidationError

from .models import SecurityEvent

EVENT_CATEGORIES = ("security", "audit")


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
        if category == "":
            return events
        if category not in EVENT_CATEGORIES:          # allow list; anything else is a client error
            raise ValidationError({"category": "Use 'security' or 'audit', or leave it empty."})
        return events.filter(category=category)
