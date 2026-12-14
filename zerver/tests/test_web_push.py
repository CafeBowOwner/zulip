import base64
import hashlib
from collections.abc import Callable
from datetime import timedelta
from unittest import mock

import jwt
import orjson
import requests
import responses
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.contrib.auth import HASH_SESSION_KEY
from django.contrib.sessions.models import Session
from django.test import override_settings
from django.utils.timezone import now as timezone_now
from typing_extensions import override

from zerver.actions.message_flags import do_update_message_flags
from zerver.actions.message_send import get_recipient_info
from zerver.actions.muted_users import do_mute_user
from zerver.actions.realm_settings import do_deactivate_realm
from zerver.actions.streams import do_change_subscription_property
from zerver.actions.user_settings import do_change_user_setting
from zerver.actions.user_topics import do_set_user_topic_visibility_policy
from zerver.actions.users import change_user_is_active
from zerver.lib.push_notifications import handle_push_notification, handle_remove_push_notification
from zerver.lib.queue import mobile_notifications_queue_name, queue_event_on_commit
from zerver.lib.sessions import delete_session
from zerver.lib.soft_deactivation import do_soft_deactivate_user
from zerver.lib.test_classes import ZulipTestCase
from zerver.lib.web_push import (
    get_vapid_public_key,
    handle_web_push_notification,
    send_web_push_notification,
)
from zerver.models import (
    Message,
    PushDeviceToken,
    Realm,
    Stream,
    Subscription,
    UserMessage,
    UserProfile,
    UserTopic,
    WebPushSubscription,
)


@override_settings(
    ZULIP_SERVICE_PUSH_NOTIFICATIONS=False, APNS_CERT_FILE=None, APNS_TOKEN_KEY_FILE=None
)
class WebPushTest(ZulipTestCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.user = self.example_user("hamlet")
        self.sender = self.example_user("cordelia")
        self.login("hamlet")
        self.browser_key = ec.generate_private_key(ec.SECP256R1())
        self.browser_public_key = self.browser_key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        self.auth = b"browser-auth-key"
        self.endpoint = "https://fcm.googleapis.com/fcm/send/test-subscription"
        self.subscription = self.create_subscription(self.endpoint)
        vapid_key = ec.generate_private_key(ec.SECP256R1())
        raw_private_key = vapid_key.private_numbers().private_value.to_bytes(32, "big")
        self.vapid_public_key = vapid_key.public_key()
        self.settings_override = override_settings(
            WEB_PUSH_VAPID_PRIVATE_KEY=base64.urlsafe_b64encode(raw_private_key)
            .rstrip(b"=")
            .decode(),
            WEB_PUSH_VAPID_CONTACT="mailto:admin@example.com",
        )
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)

    def create_subscription(self, endpoint: str) -> WebPushSubscription:
        session_key = self.client.session.session_key
        assert session_key is not None
        return WebPushSubscription.objects.create(
            user=self.user,
            session_id=session_key,
            endpoint=endpoint,
            endpoint_hash=hashlib.sha256(endpoint.encode()).hexdigest(),
            p256dh=base64.urlsafe_b64encode(self.browser_public_key).rstrip(b"=").decode(),
            auth=base64.urlsafe_b64encode(self.auth).rstrip(b"=").decode(),
        )

    def create_pending_dm(self) -> int:
        return self.send_personal_message(
            self.sender, self.user, skip_capture_on_commit_callbacks=True
        )

    def decrypt_payload(self, body: bytes) -> bytes:
        salt = body[:16]
        self.assertEqual(int.from_bytes(body[16:20], "big"), 4096)
        self.assertEqual(body[20], 65)
        sender_public_key = body[21:86]
        sender_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), sender_public_key)
        shared_secret = self.browser_key.exchange(ec.ECDH(), sender_key)
        # Derive the receiver's keys as specified by RFC 8291, independently of pywebpush.
        key_material = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.auth,
            info=b"WebPush: info\x00" + self.browser_public_key + sender_public_key,
        ).derive(shared_secret)
        content_key = HKDF(
            algorithm=hashes.SHA256(), length=16, salt=salt, info=b"Content-Encoding: aes128gcm\x00"
        ).derive(key_material)
        nonce = HKDF(
            algorithm=hashes.SHA256(), length=12, salt=salt, info=b"Content-Encoding: nonce\x00"
        ).derive(key_material)
        return AESGCM(content_key).decrypt(nonce, body[86:], None)

    @responses.activate
    def test_direct_delivery_encryption_and_vapid(self) -> None:
        responses.post(self.endpoint, status=201)
        with (
            mock.patch(
                "zerver.lib.push_notifications.prepare_payload_and_send_push_notifications"
            ) as mobile,
            mock.patch("zerver.lib.web_push.queue_event_on_commit") as enqueue,
        ):
            message_id = self.send_personal_message(
                self.sender, self.user, "Private message content"
            )
            mobile.assert_not_called()
            enqueue.assert_not_called()
        self.assert_length(responses.calls, 1)
        request = responses.calls[0].request
        self.assertEqual(request.headers["Content-Encoding"], "aes128gcm")
        self.assertEqual(request.headers["TTL"], "300")
        assert isinstance(request.body, bytes)
        self.assertEqual(
            self.decrypt_payload(request.body), orjson.dumps({"message_id": message_id}) + b"\x02"
        )
        authorization = request.headers["Authorization"]
        assert isinstance(authorization, str)
        token, public_key = authorization.removeprefix("vapid t=").split(",k=")
        self.assertEqual(public_key, get_vapid_public_key())
        claims = jwt.decode(
            token,
            self.vapid_public_key,
            algorithms=["ES256"],
            audience="https://fcm.googleapis.com",
        )
        self.assertEqual(claims["sub"], "mailto:admin@example.com")
        self.assertLessEqual(claims["exp"], timezone_now().timestamp() + 24 * 3600)

        handle_push_notification(
            self.user.id, {"message_id": message_id, "trigger": "direct_message"}
        )
        self.assert_length(responses.calls, 1)
        handle_remove_push_notification(self.user.id, [message_id])
        self.assert_length(responses.calls, 1)
        self.assertFalse(
            UserMessage.objects.get(
                user_profile=self.user, message_id=message_id
            ).flags.active_mobile_push_notification
        )

    def test_browser_only_recipient_is_eligible(self) -> None:
        message_id = self.create_pending_dm()
        message = Message.objects.get(id=message_id)
        info = get_recipient_info(
            realm_id=self.user.realm_id,
            recipient=message.recipient,
            sender_id=self.sender.id,
            stream_topic=None,
        )
        self.assertIn(self.user.id, info.push_device_registered_user_ids)
        with override_settings(WEB_PUSH_VAPID_PRIVATE_KEY=None):
            info = get_recipient_info(
                realm_id=self.user.realm_id,
                recipient=message.recipient,
                sender_id=self.sender.id,
                stream_topic=None,
            )
        self.assertNotIn(self.user.id, info.push_device_registered_user_ids)
        self.subscription.delete()
        info = get_recipient_info(
            realm_id=self.user.realm_id,
            recipient=message.recipient,
            sender_id=self.sender.id,
            stream_topic=None,
        )
        self.assertNotIn(self.user.id, info.push_device_registered_user_ids)

    @responses.activate
    def test_first_subscription_rechecks_read_message(self) -> None:
        message_id = self.create_pending_dm()
        with self.captureOnCommitCallbacks(execute=True):
            do_update_message_flags(self.user, "add", "read", [message_id])
        responses.post(self.endpoint, status=201)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_first_subscription_rechecks_message_access(self) -> None:
        message_id = self.create_pending_dm()
        UserMessage.objects.filter(user_profile=self.user, message_id=message_id).delete()
        responses.post(self.endpoint, status=201)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_first_subscription_rechecks_user_status(self) -> None:
        message_id = self.create_pending_dm()
        change_user_is_active(UserProfile.objects.get(id=self.user.id), False)
        self.assertTrue(self.user.is_active)
        responses.post(self.endpoint, status=201)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_first_subscription_rechecks_push_preferences(self) -> None:
        message_id = self.create_pending_dm()
        current_user = UserProfile.objects.get(id=self.user.id)
        with self.captureOnCommitCallbacks(execute=True):
            do_change_user_setting(
                current_user, "enable_offline_push_notifications", False, acting_user=None
            )
            do_change_user_setting(
                current_user, "enable_online_push_notifications", False, acting_user=None
            )
        self.assertTrue(self.user.enable_offline_push_notifications)
        self.assertTrue(self.user.enable_online_push_notifications)
        responses.post(self.endpoint, status=201)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_read_inaccessible_and_disabled_notifications(self) -> None:
        message_id = self.create_pending_dm()
        UserMessage.objects.filter(user_profile=self.user, message_id=message_id).update(
            flags=UserMessage.flags.read
        )
        handle_push_notification(
            self.user.id, {"message_id": message_id, "trigger": "direct_message"}
        )
        other_message_id = self.send_personal_message(self.sender, self.example_user("iago"))
        handle_push_notification(
            self.user.id, {"message_id": other_message_id, "trigger": "direct_message"}
        )
        with self.captureOnCommitCallbacks(execute=True):
            do_change_user_setting(
                self.user, "enable_offline_push_notifications", False, acting_user=None
            )
            do_change_user_setting(
                self.user, "enable_online_push_notifications", False, acting_user=None
            )
        unread_message_id = self.send_personal_message(self.sender, self.user)
        handle_push_notification(
            self.user.id, {"message_id": unread_message_id, "trigger": "direct_message"}
        )
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_expired_subscriptions(self) -> None:
        message_id = self.create_pending_dm()
        self.subscription.delete()
        for status in [404, 410]:
            with self.subTest(status=status):
                subscription = self.create_subscription(self.endpoint)
                responses.post(self.endpoint, status=status)
                send_web_push_notification(self.user, message_id)
                self.assertFalse(WebPushSubscription.objects.filter(id=subscription.id).exists())
                responses.reset()

    @responses.activate
    def test_transient_errors_and_redirects(self) -> None:
        message_id = self.create_pending_dm()
        errors: list[tuple[int, str | Exception, dict[str, str]]] = [
            (503, "", {}),
            (200, requests.ConnectionError(), {}),
            (307, "", {"Location": "https://web.push.apple.com/push/other"}),
        ]
        for status, body, headers in errors:
            with self.subTest(status=status, body=body):
                responses.post(self.endpoint, status=status, body=body, headers=headers)
                with self.assertLogs("zerver.lib.web_push", level="WARNING"):
                    send_web_push_notification(self.user, message_id)
                self.assert_length(responses.calls, 1)
                self.assertTrue(
                    WebPushSubscription.objects.filter(id=self.subscription.id).exists()
                )
                responses.reset()

    @responses.activate
    def test_invalid_sessions_are_removed(self) -> None:
        message_id = self.create_pending_dm()
        session = Session.objects.get(session_key=self.subscription.session_id)
        session.expire_date = timezone_now() - timedelta(seconds=1)
        session.save(update_fields=["expire_date"])
        send_web_push_notification(self.user, message_id)
        self.assertFalse(WebPushSubscription.objects.filter(id=self.subscription.id).exists())
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_stale_session_auth_hash(self) -> None:
        message_id = self.create_pending_dm()
        session = self.client.session
        session[HASH_SESSION_KEY] = "invalid"
        session.save()
        send_web_push_notification(self.user, message_id)
        self.assertFalse(WebPushSubscription.objects.filter(id=self.subscription.id).exists())
        self.assert_length(responses.calls, 0)

    def test_invalid_vapid_key(self) -> None:
        for key in [None, "invalid", "!" * 43, "A" * 43]:
            with self.subTest(key=key), override_settings(WEB_PUSH_VAPID_PRIVATE_KEY=key):
                self.assertIsNone(get_vapid_public_key())

    @responses.activate
    def test_no_registered_subscriptions(self) -> None:
        self.subscription.delete()
        with mock.patch("zerver.lib.web_push.queue_event_on_commit") as enqueue:
            send_web_push_notification(self.user, 123)
        enqueue.assert_not_called()
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_invalid_vapid_contact(self) -> None:
        message_id = self.create_pending_dm()
        with (
            override_settings(WEB_PUSH_VAPID_CONTACT="invalid"),
            self.assertLogs("zerver.lib.web_push", level="WARNING"),
        ):
            send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_untrusted_stored_endpoint(self) -> None:
        message_id = self.create_pending_dm()
        self.subscription.endpoint = "https://127.0.0.1/internal"
        self.subscription.save(update_fields=["endpoint"])
        send_web_push_notification(self.user, message_id)
        self.assertFalse(WebPushSubscription.objects.filter(id=self.subscription.id).exists())
        self.assert_length(responses.calls, 0)

    def test_web_push_failure_does_not_block_native_delivery(self) -> None:
        PushDeviceToken.objects.create(
            user=self.user, kind=PushDeviceToken.FCM, token="native-token"
        )
        with (
            mock.patch(
                "zerver.lib.push_notifications.push_notifications_configured", return_value=True
            ),
            mock.patch("zerver.lib.web_push.webpush", side_effect=ValueError(self.endpoint)),
            mock.patch("zerver.lib.push_notifications.send_push_notifications_legacy") as native,
            self.assertLogs("zerver.lib.web_push", level="WARNING") as logs,
        ):
            self.send_personal_message(self.sender, self.user)
        native.assert_called_once()
        self.assertEqual(
            logs.output,
            [
                f"WARNING:zerver.lib.web_push:Web Push encryption or VAPID configuration failed for subscription {self.subscription.id}"
            ],
        )

    @responses.activate
    def test_browser_only_registration_does_not_contact_bouncer(self) -> None:
        responses.post(self.endpoint, status=201)
        with (
            mock.patch(
                "zerver.lib.push_notifications.push_notifications_configured", return_value=True
            ),
            mock.patch("zerver.lib.push_notifications.send_json_to_push_bouncer") as bouncer,
        ):
            self.send_personal_message(self.sender, self.user)
        self.assert_length(responses.calls, 1)
        bouncer.assert_not_called()

    @responses.activate
    def test_muted_sender_is_not_notified(self) -> None:
        with self.captureOnCommitCallbacks(execute=True):
            do_mute_user(self.user, self.sender)
        self.send_personal_message(self.sender, self.user)
        self.assert_length(responses.calls, 0)

    def subscribe_to_web_push_channel(self) -> Stream:
        stream = self.subscribe(self.user, "web-push-channel")
        self.subscribe(self.sender, stream.name)
        return stream

    def set_channel_push_notifications(self, stream: Stream, enabled: bool) -> None:
        subscription = Subscription.objects.get(user_profile=self.user, recipient=stream.recipient)
        with self.captureOnCommitCallbacks(execute=True):
            do_change_subscription_property(
                self.user,
                subscription,
                stream,
                "push_notifications",
                enabled,
                acting_user=self.user,
            )

    def assert_channel_deliveries(self, message_ids: list[int]) -> None:
        self.assertEqual(
            [call.request.url for call in responses.calls], [self.endpoint] * len(message_ids)
        )
        for call, message_id in zip(responses.calls, message_ids, strict=True):
            body = call.request.body
            assert isinstance(body, bytes)
            self.assertEqual(
                self.decrypt_payload(body), orjson.dumps({"message_id": message_id}) + b"\x02"
            )

    @responses.activate
    def test_channel_mentions_without_channel_notifications(self) -> None:
        stream = self.subscribe_to_web_push_channel()
        responses.post(self.endpoint, status=201)

        ordinary_id = self.send_stream_message(self.sender, stream.name, "Ordinary message")
        self.assert_channel_deliveries([])
        mention_id = self.send_stream_message(
            self.sender, stream.name, f"Personal mention @**{self.user.full_name}**", "mention"
        )
        self.assert_channel_deliveries([mention_id])
        self.assertFalse(
            UserMessage.objects.get(
                user_profile=self.user, message_id=ordinary_id
            ).flags.active_mobile_push_notification
        )
        user_message = UserMessage.objects.get(user_profile=self.user, message_id=mention_id)
        self.assertTrue(user_message.flags.mentioned)
        self.assertTrue(user_message.flags.active_mobile_push_notification)
        wildcard_id = self.send_stream_message(
            self.sender, stream.name, "Wildcard mention @**all**", "wildcard"
        )
        self.assertTrue(
            UserMessage.objects.get(
                user_profile=self.user, message_id=wildcard_id
            ).flags.stream_wildcard_mentioned
        )
        self.assert_channel_deliveries([mention_id, wildcard_id])

    @responses.activate
    def test_channel_subscription_overrides_global_notifications(self) -> None:
        stream = self.subscribe_to_web_push_channel()
        responses.post(self.endpoint, status=201)

        self.send_stream_message(self.sender, stream.name)
        self.assert_channel_deliveries([])
        with self.captureOnCommitCallbacks(execute=True):
            do_change_user_setting(
                self.user, "enable_stream_push_notifications", True, acting_user=self.user
            )
        inherited_id = self.send_stream_message(self.sender, stream.name)
        self.assert_channel_deliveries([inherited_id])
        self.set_channel_push_notifications(stream, False)
        self.send_stream_message(self.sender, stream.name)
        self.assert_channel_deliveries([inherited_id])
        with self.captureOnCommitCallbacks(execute=True):
            do_change_user_setting(
                self.user, "enable_stream_push_notifications", False, acting_user=self.user
            )
        self.set_channel_push_notifications(stream, True)
        enabled_id = self.send_stream_message(self.sender, stream.name)
        self.assert_channel_deliveries([inherited_id, enabled_id])

    @responses.activate
    def test_muted_channel_notifications(self) -> None:
        stream = self.subscribe_to_web_push_channel()
        self.set_channel_push_notifications(stream, True)
        subscription = Subscription.objects.get(user_profile=self.user, recipient=stream.recipient)
        with self.captureOnCommitCallbacks(execute=True):
            do_change_subscription_property(
                self.user, subscription, stream, "is_muted", True, acting_user=self.user
            )
        responses.post(self.endpoint, status=201)
        self.send_stream_message(self.sender, stream.name, "Ordinary message")
        wildcard_id = self.send_stream_message(
            self.sender, stream.name, "Wildcard mention @**all**"
        )
        self.assertTrue(
            UserMessage.objects.get(
                user_profile=self.user, message_id=wildcard_id
            ).flags.stream_wildcard_mentioned
        )
        self.assert_channel_deliveries([])
        mention_id = self.send_stream_message(
            self.sender, stream.name, f"Personal mention @**{self.user.full_name}**", "mention"
        )
        self.assert_channel_deliveries([mention_id])
        with self.captureOnCommitCallbacks(execute=True):
            do_set_user_topic_visibility_policy(
                self.user, stream, "unmuted", visibility_policy=UserTopic.VisibilityPolicy.UNMUTED
            )
        unmuted_id = self.send_stream_message(
            self.sender, stream.name, "Explicitly unmuted topic", "unmuted"
        )
        self.assert_channel_deliveries([mention_id, unmuted_id])

    @responses.activate
    def test_muted_topic_notifications(self) -> None:
        stream = self.subscribe_to_web_push_channel()
        self.set_channel_push_notifications(stream, True)
        with self.captureOnCommitCallbacks(execute=True):
            do_set_user_topic_visibility_policy(
                self.user, stream, "muted", visibility_policy=UserTopic.VisibilityPolicy.MUTED
            )
        responses.post(self.endpoint, status=201)
        self.send_stream_message(self.sender, stream.name, "Ordinary message", "muted")
        wildcard_id = self.send_stream_message(
            self.sender, stream.name, "Wildcard mention @**all**", "muted"
        )
        self.assertTrue(
            UserMessage.objects.get(
                user_profile=self.user, message_id=wildcard_id
            ).flags.stream_wildcard_mentioned
        )
        self.assert_channel_deliveries([])
        mention_id = self.send_stream_message(
            self.sender, stream.name, f"Personal mention @**{self.user.full_name}**", "muted"
        )
        self.assert_channel_deliveries([mention_id])
        unmuted_id = self.send_stream_message(
            self.sender, stream.name, "Different unmuted topic", "unmuted"
        )
        self.assert_channel_deliveries([mention_id, unmuted_id])

    @responses.activate
    def test_muted_sender_channel_notifications(self) -> None:
        stream = self.subscribe_to_web_push_channel()
        self.set_channel_push_notifications(stream, True)
        responses.post(self.endpoint, status=201)
        delivered_id = self.send_stream_message(self.sender, stream.name)
        self.assert_channel_deliveries([delivered_id])
        with self.captureOnCommitCallbacks(execute=True):
            do_mute_user(self.user, self.sender)
        for content in ["Ordinary message", f"Personal mention @**{self.user.full_name}**"]:
            message_id = self.send_stream_message(self.sender, stream.name, content)
            user_message = UserMessage.objects.get(user_profile=self.user, message_id=message_id)
            self.assertTrue(user_message.flags.read)
            self.assertFalse(user_message.flags.active_mobile_push_notification)
        self.assert_channel_deliveries([delivered_id])

    @responses.activate
    def test_channel_message_read_before_dispatch(self) -> None:
        stream = self.subscribe_to_web_push_channel()
        with self.captureOnCommitCallbacks(execute=True):
            message_id = self.send_stream_message(
                self.sender,
                stream.name,
                f"Personal mention @**{self.user.full_name}**",
                skip_capture_on_commit_callbacks=True,
            )
            do_update_message_flags(self.user, "add", "read", [message_id])
        self.assert_channel_deliveries([])
        user_message = UserMessage.objects.get(user_profile=self.user, message_id=message_id)
        self.assertTrue(user_message.flags.read)
        self.assertFalse(user_message.flags.active_mobile_push_notification)

    @responses.activate
    def test_inactive_user_or_realm(self) -> None:
        message_id = self.create_pending_dm()
        responses.post(self.endpoint, status=201)
        change_user_is_active(self.user, False)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 0)
        change_user_is_active(self.user, True)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 1)
        do_deactivate_realm(
            Realm.objects.get(id=self.user.realm_id),
            acting_user=None,
            deactivation_reason="owner_request",
            email_owners=False,
        )
        self.assertFalse(self.user.realm.deactivated)
        send_web_push_notification(self.user, message_id)
        self.assert_length(responses.calls, 1)

    @responses.activate
    def test_multiple_browser_subscriptions(self) -> None:
        self.client = self.client_class()
        self.login("hamlet")
        second_endpoint = "https://updates.push.services.mozilla.com/wpush/v2/second"
        second_subscription = self.create_subscription(second_endpoint)
        responses.post(self.endpoint, status=201)
        responses.post(second_endpoint, status=201)
        with mock.patch(
            "zerver.lib.web_push.queue_event_on_commit", wraps=queue_event_on_commit
        ) as enqueue:
            message_id = self.send_personal_message(self.sender, self.user)
        enqueue.assert_called_once_with(
            mobile_notifications_queue_name(self.user.id),
            {
                "type": "web_push",
                "user_profile_id": self.user.id,
                "subscription_id": second_subscription.id,
                "message_id": message_id,
            },
        )
        self.assert_length(responses.calls, 2)
        self.assertEqual(
            [call.request.url for call in responses.calls], [self.endpoint, second_endpoint]
        )
        request = responses.calls[1].request
        authorization = request.headers["Authorization"]
        assert isinstance(authorization, str)
        token = authorization.removeprefix("vapid t=").split(",k=")[0]
        claims = jwt.decode(
            token,
            self.vapid_public_key,
            algorithms=["ES256"],
            audience="https://updates.push.services.mozilla.com",
        )
        self.assertEqual(claims["aud"], "https://updates.push.services.mozilla.com")

    def check_change_during_delivery(
        self, change: Callable[[WebPushSubscription, int], None]
    ) -> None:
        self.client = self.client_class()
        self.login("hamlet")
        second_endpoint = "https://fcm.googleapis.com/fcm/send/second-browser"
        second_subscription = self.create_subscription(second_endpoint)
        self.assertNotEqual(second_subscription.session_id, self.subscription.session_id)

        def update_other_browser(
            request: requests.PreparedRequest,
        ) -> tuple[int, dict[str, str], str]:
            assert request.url is not None
            self.assertEqual(request.url, self.endpoint)
            assert isinstance(request.body, bytes)
            payload = orjson.loads(self.decrypt_payload(request.body)[:-1])
            change(second_subscription, payload["message_id"])
            return 201, {}, ""

        responses.add_callback(responses.POST, self.endpoint, callback=update_other_browser)
        responses.post(second_endpoint, status=201)
        self.send_personal_message(self.sender, self.user)
        self.assert_length(responses.calls, 1)

    @responses.activate
    def test_session_revoked_during_delivery(self) -> None:
        def revoke_session(subscription: WebPushSubscription, message_id: int) -> None:
            delete_session(Session.objects.get(session_key=subscription.session_id))
            self.assertFalse(Session.objects.filter(session_key=subscription.session_id).exists())
            self.assertFalse(WebPushSubscription.objects.filter(id=subscription.id).exists())

        self.check_change_during_delivery(revoke_session)

    @responses.activate
    def test_subscription_removed_during_delivery(self) -> None:
        def remove_subscription(subscription: WebPushSubscription, message_id: int) -> None:
            subscription_id = subscription.id
            subscription.delete()
            self.assertFalse(WebPushSubscription.objects.filter(id=subscription_id).exists())

        self.check_change_during_delivery(remove_subscription)

    @responses.activate
    def test_message_read_during_delivery(self) -> None:
        def mark_read(subscription: WebPushSubscription, message_id: int) -> None:
            UserMessage.objects.filter(user_profile=self.user, message_id=message_id).update(
                flags=UserMessage.flags.read
            )

        self.check_change_during_delivery(mark_read)

    @responses.activate
    def test_message_access_revoked_during_delivery(self) -> None:
        def revoke_access(subscription: WebPushSubscription, message_id: int) -> None:
            UserMessage.objects.filter(user_profile=self.user, message_id=message_id).delete()

        self.check_change_during_delivery(revoke_access)

    @responses.activate
    def test_push_disabled_during_delivery(self) -> None:
        def disable_push(subscription: WebPushSubscription, message_id: int) -> None:
            do_change_user_setting(
                self.user, "enable_offline_push_notifications", False, acting_user=None
            )
            do_change_user_setting(
                self.user, "enable_online_push_notifications", False, acting_user=None
            )

        self.check_change_during_delivery(disable_push)

    @responses.activate
    def test_user_deactivated_during_delivery(self) -> None:
        def deactivate_user(subscription: WebPushSubscription, message_id: int) -> None:
            change_user_is_active(self.user, False)

        self.check_change_during_delivery(deactivate_user)

    @responses.activate
    def test_queued_subscription_requires_matching_user(self) -> None:
        message_id = self.create_pending_dm()
        handle_web_push_notification(self.sender.id, self.subscription.id, message_id)
        self.assert_length(responses.calls, 0)

    @responses.activate
    def test_queued_channel_without_usermessage_requires_long_term_idle(self) -> None:
        message_id = self.send_stream_message(
            self.example_user("iago"), "Denmark", skip_capture_on_commit_callbacks=True
        )
        UserMessage.objects.filter(user_profile=self.user, message_id=message_id).delete()
        handle_web_push_notification(self.user.id, self.subscription.id, message_id)
        self.assert_length(responses.calls, 0)
        with self.assertLogs("zulip.soft_deactivation", level="INFO"):
            do_soft_deactivate_user(self.user)
        responses.post(self.endpoint, status=201)
        handle_web_push_notification(self.user.id, self.subscription.id, message_id)
        self.assert_length(responses.calls, 1)
