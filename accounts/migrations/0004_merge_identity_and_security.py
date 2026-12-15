from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("accounts", "0003_national_id_uniqueness"),
        ("accounts", "0003_user_role_constraints"),
    ]

    operations = []
