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
from zerver.lib.outgoing_http import OutgoingSession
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


def send_web_push_notification(user_profile: UserProfile, message_id: int) -> None:
    if not web_push_configured() or not user_profile.is_active or user_profile.realm.deactivated:
        return

    subscriptions = WebPushSubscription.objects.filter(user=user_profile).select_related("session")
    with OutgoingSession(role="web_push", timeout=10) as session:
        # Push endpoints are capabilities; never forward their payload to a redirect target.
        session.max_redirects = 0
        for subscription in subscriptions:
            session_data = subscription.session.get_decoded()
            if (
                subscription.session.expire_date <= timezone_now()
                or session_data.get(SESSION_KEY) != str(user_profile.id)
                or not constant_time_compare(
                    session_data.get(HASH_SESSION_KEY, ""), user_profile.get_session_auth_hash()
                )
            ):
                subscription.delete()
                continue
            try:
                validate_web_push_endpoint(subscription.endpoint)
                validate_web_push_keys(subscription.p256dh, subscription.auth)
            except JsonableError:
                subscription.delete()
                continue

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
