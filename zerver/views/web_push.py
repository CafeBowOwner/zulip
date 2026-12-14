import hashlib
from typing import Annotated, Literal

from django.contrib.sessions.models import Session
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from django.utils.timezone import now as timezone_now
from django.utils.translation import gettext as _
from django.views.decorators.debug import sensitive_variables
from pydantic import BaseModel, ConfigDict, Field, Json, StringConstraints

from zerver.decorator import human_users_only
from zerver.lib.exceptions import JsonableError
from zerver.lib.response import json_success
from zerver.lib.sessions import get_session_user_id
from zerver.lib.typed_endpoint import INTENTIONALLY_UNDOCUMENTED, ApiParamConfig, typed_endpoint
from zerver.lib.web_push import get_vapid_public_key
from zerver.lib.web_push_subscription import validate_web_push_endpoint, validate_web_push_keys
from zerver.models import UserProfile, WebPushSubscription


class WebPushKeys(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    p256dh: Annotated[str, StringConstraints(max_length=87)]
    auth: Annotated[str, StringConstraints(max_length=22)]


class WebPushSubscriptionData(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    endpoint: Annotated[str, StringConstraints(max_length=2048)]
    keys: WebPushKeys | None = None
    expiration_time: Annotated[float | None, Field(alias="expirationTime")] = None


@sensitive_variables()
@human_users_only
@typed_endpoint
def web_push_subscription(
    request: HttpRequest,
    user_profile: UserProfile,
    *,
    operation: Annotated[
        Literal["register", "unregister", "status"],
        ApiParamConfig(documentation_status=INTENTIONALLY_UNDOCUMENTED),
    ],
    subscription: Annotated[
        Json[WebPushSubscriptionData] | None,
        ApiParamConfig(documentation_status=INTENTIONALLY_UNDOCUMENTED),
    ] = None,
) -> HttpResponse:
    public_key = get_vapid_public_key()
    if subscription is not None:
        validate_web_push_endpoint(subscription.endpoint)
    elif operation != "status":
        raise JsonableError(_("Web push subscription is required."))

    with transaction.atomic(durable=True):
        # Serialize registration with session revocation.
        session = (
            Session.objects.select_for_update(no_key=True)
            .filter(session_key=request.session.session_key, expire_date__gt=timezone_now())
            .first()
        )
        if session is None or get_session_user_id(session) != user_profile.id:
            raise JsonableError(_("A valid browser session is required."))

        subscriptions = WebPushSubscription.objects.filter(user=user_profile, session=session)
        if subscription is not None:
            endpoint_hash = hashlib.sha256(subscription.endpoint.encode()).hexdigest()
            subscriptions = subscriptions.filter(endpoint_hash=endpoint_hash)

        if operation == "register":
            if public_key is None:
                raise JsonableError(_("Web push notifications are not configured."))
            assert subscription is not None
            if subscription.keys is None:
                raise JsonableError(_("Web push encryption keys are required."))
            validate_web_push_keys(subscription.keys.p256dh, subscription.keys.auth)
            existing = WebPushSubscription.objects.filter(endpoint_hash=endpoint_hash).first()
            if existing is not None and existing.session_id != session.session_key:
                expired_session = (
                    Session.objects.select_for_update(no_key=True)
                    .filter(session_key=existing.session_id, expire_date__lte=timezone_now())
                    .first()
                )
                if expired_session is not None:
                    WebPushSubscription.objects.filter(
                        id=existing.id, session=expired_session
                    ).delete()
            stored_subscription, created = WebPushSubscription.objects.get_or_create(
                endpoint_hash=endpoint_hash,
                defaults={
                    "user": user_profile,
                    "session": session,
                    "endpoint": subscription.endpoint,
                    "p256dh": subscription.keys.p256dh,
                    "auth": subscription.keys.auth,
                },
            )
            if (
                stored_subscription.user_id != user_profile.id
                or stored_subscription.session_id != session.session_key
                or stored_subscription.endpoint != subscription.endpoint
            ):
                raise JsonableError(_("Web push subscription belongs to another browser session."))
            if not created:
                stored_subscription.p256dh = subscription.keys.p256dh
                stored_subscription.auth = subscription.keys.auth
                stored_subscription.save(update_fields=["p256dh", "auth"])
            WebPushSubscription.objects.filter(user=user_profile, session=session).exclude(
                id=stored_subscription.id
            ).delete()
        elif operation == "unregister":
            subscriptions.delete()

        return json_success(
            request,
            data={"public_key": public_key, "subscribed": subscriptions.exists()},
        )
