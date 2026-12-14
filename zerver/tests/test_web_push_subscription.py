import base64
import hashlib
import sys
from collections.abc import Mapping
from datetime import timedelta
from typing import TYPE_CHECKING
from unittest import mock

import orjson
import time_machine
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.contrib.sessions.models import Session
from django.test import RequestFactory, override_settings
from django.utils.crypto import get_random_string
from django.utils.timezone import now as timezone_now
from django.views.debug import ExceptionReporter

from zerver.filters import ZulipExceptionReporterFilter
from zerver.lib.exceptions import JsonableError
from zerver.lib.sessions import delete_user_sessions
from zerver.lib.test_classes import ZulipTestCase
from zerver.models import WebPushSubscription
from zerver.views.web_push import web_push_subscription

if TYPE_CHECKING:
    from django.test.client import _MonkeyPatchedWSGIResponse as TestHttpResponse

VAPID_PRIVATE_KEY = base64.urlsafe_b64encode((1).to_bytes(32, "big")).decode().rstrip("=")
P256DH = (
    base64.urlsafe_b64encode(
        ec.derive_private_key(2, ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    )
    .decode()
    .rstrip("=")
)
AUTH = base64.urlsafe_b64encode(b"0123456789abcdef").decode().rstrip("=")
ENDPOINT = "https://fcm.googleapis.com/fcm/send/test-subscription"


@override_settings(WEB_PUSH_VAPID_PRIVATE_KEY=VAPID_PRIVATE_KEY)
class WebPushSubscriptionTest(ZulipTestCase):
    def subscription_data(self, endpoint: str = ENDPOINT) -> dict[str, object]:
        return {
            "endpoint": endpoint,
            "keys": {"p256dh": P256DH, "auth": AUTH},
            "expirationTime": None,
        }

    def post_subscription(
        self, operation: str, subscription: Mapping[str, object] | None = None
    ) -> "TestHttpResponse":
        data = {"operation": operation}
        if subscription is not None:
            data["subscription"] = orjson.dumps(subscription).decode()
        return self.client_post("/json/web_push/subscription", data)

    def test_register_status_and_unregister(self) -> None:
        self.login("hamlet")
        data = self.assert_json_success(self.post_subscription("status"))
        self.assertFalse(data["subscribed"])
        self.assert_length(data["public_key"], 87)

        data = self.assert_json_success(
            self.post_subscription("register", self.subscription_data())
        )
        self.assertTrue(data["subscribed"])
        subscription = WebPushSubscription.objects.get()
        self.assertEqual(subscription.user_id, self.example_user("hamlet").id)
        self.assertEqual(subscription.session_id, self.client.session.session_key)
        self.assertEqual(subscription.endpoint, ENDPOINT)
        self.assertEqual(subscription.endpoint_hash, hashlib.sha256(ENDPOINT.encode()).hexdigest())
        self.assertEqual(subscription.p256dh, P256DH)
        self.assertEqual(subscription.auth, AUTH)

        for query in (None, {"endpoint": ENDPOINT}):
            data = self.assert_json_success(self.post_subscription("status", query))
            self.assertTrue(data["subscribed"])
        data = self.assert_json_success(
            self.post_subscription("status", {"endpoint": ENDPOINT + "-other"})
        )
        self.assertFalse(data["subscribed"])

        for _ in range(2):
            data = self.assert_json_success(
                self.post_subscription("unregister", {"endpoint": ENDPOINT})
            )
            self.assertFalse(data["subscribed"])
            self.assertFalse(WebPushSubscription.objects.exists())

    def test_repeated_registration_updates_keys(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        subscription = self.subscription_data()
        updated_auth = base64.urlsafe_b64encode(b"fedcba9876543210").decode().rstrip("=")
        subscription["keys"] = {"p256dh": P256DH, "auth": updated_auth}
        self.assert_json_success(self.post_subscription("register", subscription))
        self.assertEqual(WebPushSubscription.objects.count(), 1)
        self.assertEqual(WebPushSubscription.objects.get().auth, updated_auth)

    @override_settings(DEBUG=False)
    def test_exception_report_redacts_subscription_credentials(self) -> None:
        self.login("hamlet")
        request = RequestFactory().post(
            "/json/web_push/subscription",
            {
                "operation": "register",
                "subscription": orjson.dumps(self.subscription_data()).decode(),
            },
        )
        request.session = self.client.session
        user = self.example_user("hamlet")
        request.user = user
        with mock.patch.object(
            WebPushSubscription.objects,
            "get_or_create",
            side_effect=RuntimeError("Database failure"),
        ):
            try:
                web_push_subscription(request, user, operation="register")
            except RuntimeError:
                exc_type, exc_value, traceback = sys.exc_info()
            else:
                self.fail("Expected database failure")
        reporter = ExceptionReporter(request, exc_type, exc_value, traceback)
        reporter.filter = ZulipExceptionReporterFilter()
        report = reporter.get_traceback_text()
        self.assertNotIn(ENDPOINT, report)
        self.assertNotIn(P256DH, report)
        self.assertNotIn(AUTH, report)

    def test_supported_push_services(self) -> None:
        self.login("hamlet")
        for endpoint in (
            "https://fcm.googleapis.com/wp/test-token",
            "https://web.push.apple.com/test-token",
            "https://updates.push.services.mozilla.com/wpush/v2/test-token",
        ):
            self.assert_json_success(
                self.post_subscription("register", self.subscription_data(endpoint))
            )
            self.assertTrue(WebPushSubscription.objects.filter(endpoint=endpoint).exists())

    def test_registration_replaces_only_current_session_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        original_session_key = self.client.session.session_key
        self.client = self.client_class()
        self.login("hamlet")
        second_endpoint = ENDPOINT + "-second-browser"
        self.assert_json_success(
            self.post_subscription("register", self.subscription_data(second_endpoint))
        )
        replacement_endpoint = ENDPOINT + "-replacement"
        data = self.assert_json_success(
            self.post_subscription("register", self.subscription_data(replacement_endpoint))
        )
        self.assertTrue(data["subscribed"])
        self.assertEqual(WebPushSubscription.objects.count(), 2)
        self.assertTrue(
            WebPushSubscription.objects.filter(
                endpoint=ENDPOINT, session_id=original_session_key
            ).exists()
        )
        self.assertTrue(
            WebPushSubscription.objects.filter(
                endpoint=replacement_endpoint, session_id=self.client.session.session_key
            ).exists()
        )
        self.assertFalse(WebPushSubscription.objects.filter(endpoint=second_endpoint).exists())

    def test_failed_replacement_preserves_current_session_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        original = WebPushSubscription.objects.get()
        replacement = self.subscription_data(ENDPOINT + "-replacement")
        replacement["keys"] = {"p256dh": P256DH, "auth": "invalid"}
        self.assert_json_error(
            self.post_subscription("register", replacement), "Invalid web push encryption key."
        )
        with self.settings(WEB_PUSH_VAPID_PRIVATE_KEY=None):
            self.assert_json_error(
                self.post_subscription(
                    "register", self.subscription_data(ENDPOINT + "-replacement")
                ),
                "Web push notifications are not configured.",
            )
        original.refresh_from_db()
        self.assertEqual(original.endpoint, ENDPOINT)
        self.assertEqual(original.auth, AUTH)
        self.assertEqual(WebPushSubscription.objects.count(), 1)

    def test_other_session_cannot_take_over_or_remove_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        original = WebPushSubscription.objects.get()
        self.client = self.client_class()
        self.login("hamlet")
        other_endpoint = ENDPOINT + "-other-browser"
        self.assert_json_success(
            self.post_subscription("register", self.subscription_data(other_endpoint))
        )

        data = self.assert_json_success(self.post_subscription("status", {"endpoint": ENDPOINT}))
        self.assertFalse(data["subscribed"])
        self.assert_json_error(
            self.post_subscription("register", self.subscription_data()),
            "Web push subscription belongs to another browser session.",
        )
        self.assert_json_success(self.post_subscription("unregister", {"endpoint": ENDPOINT}))
        original.refresh_from_db()
        self.assertNotEqual(original.session_id, self.client.session.session_key)
        self.assertTrue(
            WebPushSubscription.objects.filter(
                endpoint=other_endpoint, session_id=self.client.session.session_key
            ).exists()
        )
        self.assertEqual(WebPushSubscription.objects.count(), 2)

    def test_other_user_cannot_take_over_or_remove_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        original = WebPushSubscription.objects.get()
        self.client = self.client_class()
        self.login("othello")
        self.assert_json_error(
            self.post_subscription("register", self.subscription_data()),
            "Web push subscription belongs to another browser session.",
        )
        self.assert_json_success(self.post_subscription("unregister", {"endpoint": ENDPOINT}))
        original.refresh_from_db()
        self.assertEqual(original.user_id, self.example_user("hamlet").id)

    def test_fresh_session_can_replace_expired_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        previous_session_key = WebPushSubscription.objects.get().session_id
        Session.objects.filter(session_key=previous_session_key).update(
            expire_date=timezone_now() - timedelta(seconds=1)
        )
        self.client = self.client_class()
        self.login("hamlet")
        data = self.assert_json_success(self.post_subscription("status", {"endpoint": ENDPOINT}))
        self.assertFalse(data["subscribed"])
        data = self.assert_json_success(
            self.post_subscription("register", self.subscription_data())
        )
        self.assertTrue(data["subscribed"])
        self.assertEqual(WebPushSubscription.objects.count(), 1)
        subscription = WebPushSubscription.objects.get()
        self.assertEqual(subscription.session_id, self.client.session.session_key)
        self.assertNotEqual(subscription.session_id, previous_session_key)
        self.assertTrue(Session.objects.filter(session_key=previous_session_key).exists())

    def test_logout_removes_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        self.client_post("/accounts/logout/")
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_session_revocation_removes_subscription(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        delete_user_sessions(self.example_user("hamlet"))
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_expired_session_is_rejected(self) -> None:
        self.login("hamlet")
        Session.objects.filter(session_key=self.client.session.session_key).update(
            expire_date=timezone_now() - timedelta(seconds=1)
        )
        self.assert_json_error(
            self.post_subscription("register", self.subscription_data()),
            "Not logged in: API authentication or user session required",
            status_code=401,
        )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_missing_database_session_is_rejected(self) -> None:
        self.login("hamlet")
        Session.objects.filter(session_key=self.client.session.session_key).delete()
        self.assert_json_error(
            self.post_subscription("register", self.subscription_data()),
            "Not logged in: API authentication or user session required",
            status_code=401,
        )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_session_expiring_after_authentication_is_rejected(self) -> None:
        self.login("hamlet")
        session = Session.objects.get(session_key=self.client.session.session_key)
        request = RequestFactory().post(
            "/json/web_push/subscription",
            {
                "operation": "register",
                "subscription": orjson.dumps(self.subscription_data()).decode(),
            },
        )
        request.session = self.client.session
        user = self.example_user("hamlet")
        request.user = user
        with (
            time_machine.travel(session.expire_date, tick=False),
            self.assertRaisesMessage(JsonableError, "A valid browser session is required."),
        ):
            web_push_subscription(request, user, operation="register")
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_authentication_required(self) -> None:
        for operation in ("register", "unregister", "status"):
            self.assert_json_error(
                self.post_subscription(operation, self.subscription_data()),
                "Not logged in: API authentication or user session required",
                status_code=401,
            )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_api_key_cannot_register_browser_subscription(self) -> None:
        self.assert_json_error(
            self.client_post(
                "/json/web_push/subscription",
                {
                    "operation": "register",
                    "subscription": orjson.dumps(self.subscription_data()).decode(),
                },
                HTTP_AUTHORIZATION=self.encode_user(self.example_user("hamlet")),
            ),
            "Not logged in: API authentication or user session required",
            status_code=401,
        )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_csrf_required(self) -> None:
        self.login("hamlet")
        self.client.handler.enforce_csrf_checks = True
        with self.assertLogs("django.security.csrf", level="WARNING"):
            result = self.post_subscription("register", self.subscription_data())
        self.assertEqual(result.status_code, 403)
        self.assertFalse(WebPushSubscription.objects.exists())

        token = get_random_string(32)
        self.client.cookies[settings.CSRF_COOKIE_NAME] = token
        result = self.client_post(
            "/json/web_push/subscription",
            {
                "operation": "register",
                "subscription": orjson.dumps(self.subscription_data()).decode(),
            },
            HTTP_X_CSRFTOKEN=token,
        )
        self.assert_json_success(result)
        with self.assertLogs("django.security.csrf", level="WARNING"):
            result = self.post_subscription("unregister", {"endpoint": ENDPOINT})
        self.assertEqual(result.status_code, 403)
        self.assertTrue(WebPushSubscription.objects.exists())

    def test_registration_requires_configuration(self) -> None:
        self.login("hamlet")
        self.assert_json_success(self.post_subscription("register", self.subscription_data()))
        with self.settings(WEB_PUSH_VAPID_PRIVATE_KEY=""):
            data = self.assert_json_success(self.post_subscription("status"))
            self.assertIsNone(data["public_key"])
            self.assert_json_error(
                self.post_subscription("register", self.subscription_data()),
                "Web push notifications are not configured.",
            )
            self.assert_json_success(self.post_subscription("unregister", {"endpoint": ENDPOINT}))
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_registration_requires_subscription_and_keys(self) -> None:
        self.login("hamlet")
        for operation in ("register", "unregister"):
            self.assert_json_error(
                self.post_subscription(operation), "Web push subscription is required."
            )
        self.assert_json_error(
            self.post_subscription("register", {"endpoint": ENDPOINT}),
            "Web push encryption keys are required.",
        )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_reject_invalid_endpoints(self) -> None:
        self.login("hamlet")
        for endpoint in (
            "http://fcm.googleapis.com/test-token",
            "https://fcm.googleapis.com.evil.example/test-token",
            "https://evil.example/test-token",
            "https://localhost/test-token",
            "https://127.0.0.1/test-token",
            "https://[::1]/test-token",
            "https://fcm.googleapis.com:443/test-token",
            "https://user@fcm.googleapis.com/test-token",
            "https://fcm.googleapis.com/",
            "https://fcm.googleapis.com",
            "https://fcm.googleapis.com/token?query=secret",
            "https://fcm.googleapis.com/token?",
            "https://fcm.googleapis.com/token#fragment",
            "https://fcm.googleapis.com/token#",
            "https://fcm.googleapis.com/\\token",
            "https://fcm.googleapis.com/\ntoken",
            "https://fcm.googleapis.com/☃",
            "https://[invalid/token",
        ):
            with self.subTest(endpoint=endpoint):
                self.assert_json_error(
                    self.post_subscription("register", self.subscription_data(endpoint)),
                    "Invalid web push endpoint.",
                )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_reject_invalid_keys(self) -> None:
        self.login("hamlet")
        for p256dh, auth in (
            ("not-base64!", AUTH),
            (P256DH, "!"),
            ("a", AUTH),
            ("AA", AUTH),
            (P256DH, "AA"),
            (P256DH, AUTH[:-1] + "h"),
            (base64.urlsafe_b64encode(b"\x03" * 65).decode().rstrip("="), AUTH),
            (base64.urlsafe_b64encode(b"\x04" + b"\x00" * 64).decode().rstrip("="), AUTH),
        ):
            with self.subTest(p256dh=p256dh, auth=auth):
                subscription = self.subscription_data()
                subscription["keys"] = {"p256dh": p256dh, "auth": auth}
                self.assert_json_error(
                    self.post_subscription("register", subscription),
                    "Invalid web push encryption key.",
                )
        self.assertFalse(WebPushSubscription.objects.exists())

    def test_invalid_subscription_json(self) -> None:
        self.login("hamlet")
        self.assert_json_error(
            self.client_post(
                "/json/web_push/subscription", {"operation": "register", "subscription": "{"}
            ),
            "subscription is not valid JSON",
        )
        self.assertFalse(WebPushSubscription.objects.exists())
