"""
Profile API: GET and PATCH /api/profile/

Mass assignment prevention (Lecture 8): the serializer lists exactly which fields exist, and
username/role are read-only. Sending {"role": "admin"} or {"is_superuser": true} changes nothing.
"""
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from rest_framework import generics, serializers

from security.validators import normalize_account_email, normalize_person_name

from .identity import identity_conflict
from .models import User


class ProfileSerializer(serializers.ModelSerializer):
    first_name = serializers.CharField(allow_blank=True, trim_whitespace=False)
    last_name = serializers.CharField(allow_blank=True, trim_whitespace=False)
    email = serializers.EmailField(max_length=254, required=False, allow_blank=False)

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "role", "mfa_enabled"]
        read_only_fields = ["username", "role", "mfa_enabled"]

    def _validate_name(self, field, value):
        if self.instance is not None and value == getattr(self.instance, field):
            return value
        try:
            return normalize_person_name(value)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.messages, code=error.code) from error

    def validate_first_name(self, value):
        return self._validate_name("first_name", value)

    def validate_last_name(self, value):
        return self._validate_name("last_name", value)

    def validate_email(self, value):
        try:
            value = normalize_account_email(value)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.messages, code=error.code) from error
        if User.objects.filter(email__iexact=value).exclude(pk=self.instance.pk).exists():
            raise serializers.ValidationError("An account with this e-mail already exists.")
        return value

    def update(self, instance, validated_data):
        update_fields = []
        for field in ("first_name", "last_name", "email"):
            if field in validated_data and validated_data[field] != getattr(instance, field):
                setattr(instance, field, validated_data[field])
                update_fields.append(field)
        if update_fields:
            instance.save(update_fields=update_fields)
        return instance


class ProfileAPI(generics.RetrieveUpdateAPIView):
    serializer_class = ProfileSerializer
    http_method_names = ["get", "patch"]

    def get_object(self):
        return self.request.user           # a user can only ever see/edit their own profile

    def perform_update(self, serializer):
        try:
            with transaction.atomic(using=serializer.instance._state.db):
                serializer.save()
        except IntegrityError as error:
            conflict = identity_conflict(error)
            if conflict is None or conflict[0] != "email":
                raise
            field, message = conflict
            raise serializers.ValidationError({field: [message]}) from error
