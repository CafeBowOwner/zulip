import base64
import binascii
import logging
from functools import lru_cache

import orjson
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings
from django.contrib.auth import HASH_SESSION_KEY, SESSION_KEY
from django.utils.crypto import constant_time_compare
from django.utils.timezone import now as timezone_now
from py_vapid import VapidException
from pywebpush import WebPushException, webpush

from zerver.lib.exceptions import JsonableError
from zerver.lib.message import OnlyMessageFields, access_message_and_usermessage
from zerver.lib.outgoing_http import OutgoingSession
from zerver.lib.queue import mobile_notifications_queue_name, queue_event_on_commit
from zerver.lib.web_push_subscription import validate_web_push_endpoint, validate_web_push_keys
from zerver.models import UserProfile, WebPushSubscription

logger = logging.getLogger(__name__)


def get_vapid_public_key() -> str | None:
    return _get_vapid_public_key(settings.WEB_PUSH_VAPID_PRIVATE_KEY)


@lru_cache(maxsize=1)
def _get_vapid_public_key(private_key: str | None) -> str | None:
    if not private_key:
        return None
    try:
        raw_key = base64.b64decode(
            private_key + "=" * (-len(private_key) % 4), altchars=b"-_", validate=True
        )
        if len(raw_key) != 32:
            return None
        key = ec.derive_private_key(int.from_bytes(raw_key, "big"), ec.SECP256R1())
    except (ValueError, binascii.Error):
        return None
    public_key = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return base64.urlsafe_b64encode(public_key).rstrip(b"=").decode()


def web_push_configured() -> bool:
    return get_vapid_public_key() is not None


def _web_push_enabled_for_user(user_profile: UserProfile) -> bool:
    return (
        web_push_configured()
        and user_profile.is_active
        and not user_profile.is_bot
        and not user_profile.realm.deactivated
        and (
            user_profile.enable_offline_push_notifications
            or user_profile.enable_online_push_notifications
        )
    )


def send_web_push_notification(user_profile: UserProfile, message_id: int) -> None:
    if not _web_push_enabled_for_user(user_profile):
        return

    subscription_ids = list(
        WebPushSubscription.objects.filter(user=user_profile)
        .order_by("id")
        .values_list("id", flat=True)
    )
    if not subscription_ids:
        return
    handle_web_push_notification(user_profile.id, subscription_ids[0], message_id)
    # Separate jobs recheck authorization after earlier network requests.
    for subscription_id in subscription_ids[1:]:
        queue_event_on_commit(
            mobile_notifications_queue_name(user_profile.id),
            {
                "type": "web_push",
                "user_profile_id": user_profile.id,
                "subscription_id": subscription_id,
                "message_id": message_id,
            },
        )


def handle_web_push_notification(
    user_profile_id: int, subscription_id: int, message_id: int
) -> None:
    subscription = (
        WebPushSubscription.objects.filter(id=subscription_id, user_id=user_profile_id)
        .select_related("session", "user__realm")
        .first()
    )
    if subscription is None:
        return
    user_profile = subscription.user
    if not _web_push_enabled_for_user(user_profile):
        return
    try:
        _message, user_message = access_message_and_usermessage(
            user_profile,
            message_id,
            is_modifying_message=False,
            only_message_fields=OnlyMessageFields(
                select_related=["recipient"],
                fields=["realm_id", "recipient_id", "recipient__type", "recipient__type_id"],
            ),
        )
    except JsonableError:
        return
    if user_message is None:
        if not user_profile.long_term_idle:
            return
    elif user_message.flags.read:
        return
    _send_web_push_to_subscription(user_profile, subscription, message_id)


def _send_web_push_to_subscription(
    user_profile: UserProfile, subscription: WebPushSubscription, message_id: int
) -> None:
    session_data = subscription.session.get_decoded()
    if (
        subscription.session.expire_date <= timezone_now()
        or session_data.get(SESSION_KEY) != str(user_profile.id)
        or not constant_time_compare(
            session_data.get(HASH_SESSION_KEY, ""), user_profile.get_session_auth_hash()
        )
    ):
        subscription.delete()
        return
    try:
        validate_web_push_endpoint(subscription.endpoint)
        validate_web_push_keys(subscription.p256dh, subscription.auth)
    except JsonableError:
        subscription.delete()
        return

    with OutgoingSession(role="web_push", timeout=10) as session:
        # Push endpoints are capabilities; never forward their payload to a redirect target.
        session.max_redirects = 0
        try:
            webpush(
                subscription_info={
                    "endpoint": subscription.endpoint,
                    "keys": {"p256dh": subscription.p256dh, "auth": subscription.auth},
                },
                data=orjson.dumps({"message_id": message_id}).decode(),
                vapid_private_key=settings.WEB_PUSH_VAPID_PRIVATE_KEY,
                vapid_claims={"sub": settings.WEB_PUSH_VAPID_CONTACT},
                content_encoding="aes128gcm",
                ttl=300,
                timeout=10,
                requests_session=session,
            )
        except WebPushException as error:
            status = error.response.status_code if error.response is not None else None
            if status in (404, 410):
                subscription.delete()
            else:
                logger.warning(
                    "Web Push delivery failed for subscription %s (HTTP %s)",
                    subscription.id,
                    status,
                )
        except requests.RequestException:
            logger.warning("Web Push connection failed for subscription %s", subscription.id)
        except (VapidException, ValueError):
            logger.warning(
                "Web Push encryption or VAPID configuration failed for subscription %s",
                subscription.id,
            )
