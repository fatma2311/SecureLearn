from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import call, patch

from django.core.management.base import SystemCheckError
from django.test import Client, SimpleTestCase, override_settings
from django.urls import reverse

from accounts.national_id import load_national_id_key, national_id_key_verifier_v1
from config.startup import StartupRejected, validate_proxy_socket, validate_startup
from security.events import get_client_ip


@override_settings(SECURELEARN_DEPLOYMENT_MODE="production", SECURELEARN_PROXY_SOCKET="",
                   DEBUG=False, SECURE_SSL_REDIRECT=True, SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class StartupTests(SimpleTestCase):
    def setUp(self):
        self.config = SimpleNamespace(is_ssl=True)
        self.enterContext(patch("config.startup.connections.close_all"))

    def test_production_rejects_failed_deployment_check_before_running_migrations_check(self):
        with patch("config.startup.call_command", side_effect=SystemCheckError) as command:
            with self.assertRaises(StartupRejected):
                validate_startup(self.config)
        command.assert_called_once_with("check", deploy=True, verbosity=0)

    def test_production_refuses_insecure_serving_configuration(self):
        for unsafe in ({"DEBUG": True}, {"SECURE_SSL_REDIRECT": False}, {"CSRF_COOKIE_SECURE": False},
                       {"SESSION_COOKIE_SECURE": False}):
            with self.subTest(unsafe=unsafe), self.settings(**unsafe), patch("config.startup.call_command") as command:
                with self.assertRaises(StartupRejected):
                    validate_startup(self.config)
                command.assert_not_called()
        with self.assertRaises(StartupRejected):
            validate_startup(SimpleNamespace(is_ssl=False))

    def test_startup_checks_migrations_and_database_specific_key_binding(self):
        with patch("config.startup.call_command") as command, patch(
            "accounts.models.NationalIDKeyBinding.objects.filter",
        ) as binding:
            stored = binding.return_value.values_list.return_value.first
            stored.return_value = national_id_key_verifier_v1(load_national_id_key())
            validate_startup(self.config)
            self.assertEqual(command.call_args_list, [
                call("check", deploy=True, verbosity=0),
                call("migrate", check_unapplied=True, interactive=False, verbosity=0),
            ])
            stored.return_value = bytes(32)
            with self.assertRaisesMessage(StartupRejected, "does not match this database"):
                validate_startup(self.config)

    def test_proxy_socket_must_be_private_and_the_only_listener(self):
        with TemporaryDirectory() as directory:
            socket = str(Path(directory, "app.sock"))
            config = SimpleNamespace(address=[socket], is_ssl=False, forwarded_allow_ips=[],
                                     forwarder_headers=[], secure_scheme_headers={"X-FORWARDED-PROTO": "https"})
            validate_proxy_socket(config, socket)
            config.address.append(("127.0.0.1", 8080))
            with self.assertRaises(StartupRejected):
                validate_proxy_socket(config, socket)
            config.address = [socket]
            Path(directory).chmod(0o755)
            with self.assertRaises(StartupRejected):
                validate_proxy_socket(config, socket)

    @override_settings(SECURELEARN_PROXY_SOCKET="/run/securelearn/gunicorn.sock")
    def test_proxy_ip_requires_unix_peer_and_a_single_valid_address(self):
        request = SimpleNamespace(META={"REMOTE_ADDR": "", "HTTP_X_SECURELEARN_CLIENT_IP": "192.0.2.1",
                                        "HTTP_X_FORWARDED_FOR": "192.0.2.2"})
        self.assertEqual(get_client_ip(request), "192.0.2.1")
        request.META["HTTP_X_SECURELEARN_CLIENT_IP"] = "192.0.2.1, 192.0.2.2"
        self.assertIsNone(get_client_ip(request))
        request.META["REMOTE_ADDR"] = "192.0.2.3"
        self.assertEqual(get_client_ip(request), "192.0.2.3")
        with self.settings(SECURELEARN_PROXY_SOCKET=""):
            request.META.update(REMOTE_ADDR="", HTTP_X_SECURELEARN_CLIENT_IP="192.0.2.1")
            self.assertIsNone(get_client_ip(request))

    def test_public_authentication_forms_are_not_cacheable(self):
        for name in ("accounts:login", "accounts:register", "accounts:password_reset"):
            with self.subTest(name=name):
                response = Client().get(reverse(name), secure=True)
                self.assertEqual(response.status_code, 200)
                self.assertIn("no-store", response["Cache-Control"])
