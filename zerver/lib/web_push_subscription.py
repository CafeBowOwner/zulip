import base64
import binascii
import re
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric import ec
from django.utils.translation import gettext as _

from zerver.lib.exceptions import JsonableError

WEB_PUSH_ENDPOINT_HOSTS = frozenset(
    {"fcm.googleapis.com", "web.push.apple.com", "updates.push.services.mozilla.com"}
)


def validate_web_push_endpoint(endpoint: str) -> None:
    if (
        len(endpoint) > 2048
        or not endpoint.isascii()
        or any(ord(character) <= 32 or ord(character) == 127 for character in endpoint)
    ):
        raise JsonableError(_("Invalid web push endpoint."))
    try:
        parsed = urlsplit(endpoint)
    except ValueError:
        raise JsonableError(_("Invalid web push endpoint."))
    if (
        parsed.scheme != "https"
        or parsed.netloc not in WEB_PUSH_ENDPOINT_HOSTS
        or not parsed.path.startswith("/")
        or parsed.path == "/"
        or parsed.query
        or parsed.fragment
        or "?" in endpoint
        or "#" in endpoint
        or "\\" in endpoint
    ):
        raise JsonableError(_("Invalid web push endpoint."))


def decode_web_push_key(value: str, expected_length: int) -> bytes:
    if re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        raise JsonableError(_("Invalid web push encryption key."))
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        raise JsonableError(_("Invalid web push encryption key."))
    if (
        len(decoded) != expected_length
        or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value
    ):
        raise JsonableError(_("Invalid web push encryption key."))
    return decoded


def validate_web_push_keys(p256dh: str, auth: str) -> None:
    public_key = decode_web_push_key(p256dh, 65)
    decode_web_push_key(auth, 16)
    if public_key[0] != 4:
        raise JsonableError(_("Invalid web push encryption key."))
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
    except ValueError:
        raise JsonableError(_("Invalid web push encryption key."))
