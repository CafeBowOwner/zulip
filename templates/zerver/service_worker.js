// This standalone worker uses classic script loading for mobile browser compatibility.
/* eslint-disable import-x/unambiguous, strict, unicorn/prefer-module */

"use strict";

function get_message_id(data) {
    if (
        data === null ||
        typeof data !== "object" ||
        Array.isArray(data) ||
        Object.keys(data).length !== 1 ||
        !Object.hasOwn(data, "message_id") ||
        !Number.isSafeInteger(data.message_id) ||
        data.message_id <= 0
    ) {
        return undefined;
    }
    return data.message_id;
}

async function show_notification(message_id) {
    const tag = `zulip-message-${message_id}`;
    // Check persistent notifications even when the worker has just restarted.
    try {
        const existing = await globalThis.registration.getNotifications({tag});
        if (existing.some((notification) => notification.tag === tag)) {
            return;
        }
    } catch {
        // Some browsers support display but cannot enumerate notifications.
    }
    await globalThis.registration.showNotification("Zulip", {
        body: "新しいメッセージがあります",
        tag,
        data: {message_id},
    });
}

globalThis.addEventListener("push", (event) => {
    let payload;
    try {
        payload = event.data?.json();
    } catch {
        return;
    }
    const message_id = get_message_id(payload);
    if (message_id === undefined) {
        return;
    }
    event.waitUntil(show_notification(message_id));
});

globalThis.addEventListener("notificationclick", (event) => {
    event.notification.close();
    const message_id = get_message_id(event.notification.data);
    if (message_id !== undefined) {
        event.waitUntil(globalThis.clients.openWindow(`/#narrow/near/${message_id}`));
    }
});
