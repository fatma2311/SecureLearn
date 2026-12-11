from django.db import migrations, models
from django.db.models.functions import Upper
from psycopg import sql


def check_identities(apps, schema_editor):
    User = apps.get_model("accounts", "User")
    connection = schema_editor.connection
    # Keep the preflight and both index builds in one write-free window.
    lock = sql.SQL("LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE").format(
        sql.Identifier(User._meta.db_table),
    )
    schema_editor.execute(lock.as_string(), params=None)
    users = User.objects.using(connection.alias).order_by()
    usernames = users
    emails = users.exclude(email="")

    duplicates = []
    for field, identities in (("username", usernames), ("email", emails)):
        counts = (
            identities.values(identity=Upper(field))
            .annotate(size=models.Count("pk"))
            .filter(size__gt=1)
            .aggregate(groups=models.Count("identity"), accounts=models.Sum("size", default=0))
        )
        if counts["groups"]:
            duplicates.append(f"{field}: {counts['groups']} groups, {counts['accounts']} accounts")

    whitespace = []
    for field, identities in (("username", usernames.exclude(username="")), ("email", emails)):
        blank_pattern = {f"{field}__regex": r"^[[:space:]]+$"}
        blank = identities.filter(**blank_pattern).count()
        padded = identities.filter(
            **{f"{field}__regex": r"^[[:space:]]|[[:space:]]$"}
        ).exclude(**blank_pattern).count()
        if blank or padded:
            whitespace.append(f"{field}: {padded} padded, {blank} whitespace-only")
    if whitespace:
        print("Identity migration whitespace review (account counts): " + "; ".join(whitespace))
    if duplicates:
        raise RuntimeError("Resolve duplicate account identities before migrating. " + "; ".join(duplicates))


class Migration(migrations.Migration):
    atomic = True
    dependencies = [("accounts", "0001_initial")]
    operations = [
        migrations.RunPython(check_identities, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.UniqueConstraint(Upper("username"), name="accounts_user_username_ci_uniq"),
        ),
        migrations.AddConstraint(
            model_name="user",
            constraint=models.UniqueConstraint(
                Upper("email"), condition=~models.Q(email=""), name="accounts_user_email_ci_uniq",
            ),
        ),
    ]
