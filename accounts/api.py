"""
Profile API: GET and PATCH /api/profile/

Mass assignment prevention (Lecture 8): the serializer lists exactly which fields exist, and
username/role are read-only. Sending {"role": "admin"} or {"is_superuser": true} changes nothing.
"""
from rest_framework import generics, serializers

from security.validators import validate_person_name

from .models import User


class ProfileSerializer(serializers.ModelSerializer):
    first_name = serializers.CharField(max_length=50, validators=[validate_person_name])
    last_name = serializers.CharField(max_length=50, validators=[validate_person_name])

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "role", "mfa_enabled"]
        read_only_fields = ["username", "role", "mfa_enabled"]

    def validate_email(self, value):
        value = value.lower()
        if User.objects.filter(email__iexact=value).exclude(pk=self.instance.pk).exists():
            raise serializers.ValidationError("An account with this e-mail already exists.")
        return value


class ProfileAPI(generics.RetrieveUpdateAPIView):
    serializer_class = ProfileSerializer
    http_method_names = ["get", "patch"]

    def get_object(self):
        return self.request.user           # a user can only ever see/edit their own profile
