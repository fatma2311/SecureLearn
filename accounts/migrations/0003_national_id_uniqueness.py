from cryptography.exceptions import InvalidTag
from django.db import migrations, models
from django.db.models.functions import Length
from django.db.models.lookups import Exact
from django.views.decorators.debug import sensitive_variables

from accounts.national_id import (
    is_canonical_national_id, load_national_id_key, national_id_digest_v1, national_id_key_verifier_v1,
)
from security.crypto import decrypt_text


@sensitive_variables()
def backfill_national_ids(apps, schema_editor):
    # PostgreSQL retains the account-table write lock from AddField until the
    # atomic migration commits. Older account writers must stay stopped after it.
    alias = schema_editor.connection.alias
    User = apps.get_model("accounts", "User")
    Binding = apps.get_model("accounts", "NationalIDKeyBinding")
    users = User.objects.using(alias)
    key = load_national_id_key()
    unreadable = invalid = 0
    remaining = users.exclude(national_id_encrypted="").only("national_id_encrypted").order_by("pk")
    batch = list(remaining[:500])
    while batch:
        changed = []
        for user in batch:
            try:
                value = decrypt_text(user.national_id_encrypted)
            except (InvalidTag, KeyError, TypeError, ValueError):
                unreadable += 1
                continue
            if not is_canonical_national_id(value):
                invalid += 1
                continue
            user.national_id_blind_index = national_id_digest_v1(value, key)
            changed.append(user)
        users.bulk_update(changed, ["national_id_blind_index"])
        batch = list(remaining.filter(pk__gt=batch[-1].pk)[:500])

    duplicates = (
        users.filter(national_id_blind_index__isnull=False).order_by()
        .values("national_id_blind_index").annotate(size=models.Count("pk")).filter(size__gt=1)
        .aggregate(groups=models.Count("national_id_blind_index"), accounts=models.Sum("size", default=0))
    )
    if unreadable or invalid or duplicates["groups"]:
        raise RuntimeError(
            "National ID migration stopped for authorized review. "
            f"Duplicate groups: {duplicates['groups']}. Affected accounts: {duplicates['accounts']}. "
            f"Unreadable values: {unreadable}. Invalid values: {invalid}."
        )
    Binding.objects.using(alias).create(pk=1, verifier=national_id_key_verifier_v1(key))


class Migration(migrations.Migration):
    atomic = True
    dependencies = [("accounts", "0002_identity_uniqueness")]
    operations = [
        migrations.CreateModel(
            name="NationalIDKeyBinding",
            fields=[
                ("id", models.SmallIntegerField(default=1, editable=False, primary_key=True, serialize=False)),
                ("verifier", models.BinaryField(max_length=32)),
            ],
            options={
                "constraints": [
                    models.CheckConstraint(condition=models.Q(id=1), name="accounts_national_id_key_singleton"),
                ],
            },
        ),
        migrations.AddField(
            model_name="user",
            name="national_id_blind_index",
            field=models.BinaryField(editable=False, max_length=32, null=True),
        ),
        migrations.RunPython(backfill_national_ids, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.UniqueConstraint(fields=["national_id_blind_index"],
                                               name="accounts_user_national_id_uniq"),
        ),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.CheckConstraint(
                condition=(
                    models.Q(national_id_encrypted="", national_id_blind_index__isnull=True)
                    | (~models.Q(national_id_encrypted="")
                       & models.Q(national_id_blind_index__isnull=False)
                       & models.Q(Exact(Length("national_id_blind_index"), models.Value(32))))
                ),
                name="accounts_user_national_id_pair",
            ),
        ),
    ]
