import base64
import binascii
from functools import lru_cache

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.conf import settings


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
