"""Exercise the M3-08 migration in both directions on the PostgreSQL test database."""
from contextlib import redirect_stdout
from io import StringIO

from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.recorder import MigrationRecorder
from django.test import TransactionTestCase


BEFORE = ("accounts", "0001_initial")
AFTER = ("accounts", "0002_identity_uniqueness")
IDENTITY_INDEXES = {"accounts_user_username_ci_uniq", "accounts_user_email_ci_uniq"}


class IdentityMigrationTests(TransactionTestCase):
    def setUp(self):
        self.addCleanup(self.restore_current_schema)
        self.User = self.migrate(BEFORE).get_model("accounts", "User")

    def restore_current_schema(self):
        with redirect_stdout(StringIO()):
            executor = MigrationExecutor(connection)
            executor.migrate(executor.loader.graph.leaf_nodes())

    def migrate(self, target):
        executor = MigrationExecutor(connection)
        return executor.migrate([target]).apps

    def account_values(self, ids):
        return list(self.User.objects.filter(pk__in=ids).order_by("pk").values_list(
            "pk", "username", "email", "first_name", "role", "is_active",
        ))

    def indexes(self):
        with connection.cursor() as cursor:
            return set(connection.introspection.get_constraints(cursor, self.User._meta.db_table))

    def test_duplicate_preflight_aborts_without_rewriting_or_disclosing_accounts(self):
        with transaction.atomic():
            first = self.User.objects.create(username="Private.Case", email="Private@Example.TEST")
            second = self.User.objects.create(username="private.case", email="private@example.test")
            self.User.objects.create(username="Whitespace.Review", email=" \t ")
            snapshot = self.account_values([first.pk, second.pk])
            output = StringIO()
            with redirect_stdout(output), self.assertRaises(RuntimeError) as error:
                self.migrate(AFTER)
            message = str(error.exception)
            self.assertIn("username: 1 groups, 2 accounts", message)
            self.assertIn("email: 1 groups, 2 accounts", message)
            self.assertIn("email: 0 padded, 1 whitespace-only", output.getvalue())
            for value in (first.username, first.email, second.username, second.email, "Whitespace.Review"):
                self.assertNotIn(value, message + output.getvalue())
            self.assertEqual(self.account_values([first.pk, second.pk]), snapshot)
            self.assertNotIn(AFTER, MigrationRecorder(connection).applied_migrations())
            self.assertTrue(IDENTITY_INDEXES.isdisjoint(self.indexes()))
            transaction.set_rollback(True)

    def test_forward_and_reverse_keep_account_data_and_warn_about_whitespace(self):
        users = [
            self.User.objects.create(username=" LegacyPadded ", email=" Padded@Example.TEST "),
            self.User.objects.create(username="LegacyEmptyOne", email="", first_name="أمل"),
            self.User.objects.create(username="LegacyEmptyTwo", email="", is_active=False),
            self.User.objects.create(username="LegacyWhitespace", email=" \t "),
            self.User.objects.create(username=" \t ", email="unique@example.test"),
        ]
        ids = [user.pk for user in users]
        snapshot = self.account_values(ids)
        output = StringIO()
        with redirect_stdout(output):
            self.migrate(AFTER)
        self.assertIn("username: 1 padded, 1 whitespace-only", output.getvalue())
        self.assertIn("email: 1 padded, 1 whitespace-only", output.getvalue())
        self.assertNotIn("Padded@Example.TEST", output.getvalue())
        self.assertEqual(self.account_values(ids), snapshot)
        self.assertTrue(IDENTITY_INDEXES.issubset(self.indexes()))
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.User.objects.create(username="legacyemptyone")

        self.migrate(BEFORE)
        self.assertTrue(IDENTITY_INDEXES.isdisjoint(self.indexes()))
        self.assertIn("accounts_user_username_key", self.indexes())
        self.assertEqual(self.account_values(ids), snapshot)
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.User.objects.create(username="LegacyEmptyOne")
        with transaction.atomic():
            self.User.objects.create(username="legacyemptyone", email="unique@example.test")
            transaction.set_rollback(True)
