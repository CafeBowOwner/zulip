import assert from "minimalistic-assert";
import * as z from "zod/mini";

import {csrf_token} from "./csrf.ts";
import {$t} from "./i18n.ts";

const response_schema = z.object({
    result: z.literal("success"),
    public_key: z.nullable(z.string()),
    subscribed: z.boolean(),
});

export async function update_subscription(
    operation: "register" | "unregister" | "status",
    subscription: PushSubscription | null,
): Promise<z.infer<typeof response_schema>> {
    assert(csrf_token !== undefined);
    const body = new URLSearchParams({operation});
    if (subscription !== null) {
        body.set(
            "subscription",
            JSON.stringify(
                operation === "register" ? subscription : {endpoint: subscription.endpoint},
            ),
        );
    }
    // Access gateways may redirect an expired session to an external sign-in page.
    const response = await fetch("/json/web_push/subscription", {
        method: "POST",
        mode: "same-origin",
        redirect: "error",
        headers: {"X-CSRFToken": csrf_token},
        body,
        signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) {
        throw new Error("Web Push request failed");
    }
    return response_schema.parse(await response.json());
}

export async function enable(manager: PushManager, public_key: string): Promise<void> {
    // iOS requires a user gesture, before any other asynchronous work.
    if ((await Notification.requestPermission()) !== "granted") {
        throw new Error("Notification permission denied");
    }
    const existing = await manager.getSubscription();
    const subscription =
        existing ??
        (await manager.subscribe({
            applicationServerKey: public_key,
            userVisibleOnly: true,
        }));
    try {
        const result = await update_subscription("register", subscription);
        assert(result.subscribed);
    } catch (error) {
        if (!existing) {
            await subscription.unsubscribe();
        }
        throw error;
    }
}

export async function disable(manager: PushManager): Promise<boolean> {
    const subscription = await manager.getSubscription();
    if (!subscription) {
        return true;
    }
    // Even when sign-in has expired, the browser can stop delivery locally.
    const [server, browser] = await Promise.allSettled([
        update_subscription("unregister", subscription),
        subscription.unsubscribe(),
    ]);
    if (browser.status === "rejected" || (!browser.value && (await manager.getSubscription()))) {
        throw new Error("Browser subscription removal failed");
    }
    return server.status === "fulfilled" && !server.value.subscribed;
}

export async function set_up($container: JQuery): Promise<void> {
    if (
        !window.isSecureContext ||
        !("serviceWorker" in navigator) ||
        !window.PushManager ||
        !window.Notification
    ) {
        return;
    }
    const $button = $container.find(".web-push-toggle");
    const $status = $container.find(".web-push-status");
    const failure = $t({
        defaultMessage:
            "Could not update web push notifications. Check your browser permissions and sign in again.",
    });
    try {
        await navigator.serviceWorker.register("/service-worker.js");
        const {pushManager} = await navigator.serviceWorker.ready;
        const subscription = await pushManager.getSubscription();
        const {public_key, subscribed} = await update_subscription("status", subscription);
        if (public_key === null) {
            return;
        }
        let enabled = subscription !== null && subscribed;
        function render(): void {
            $button
                .find(".action-button-label")
                .text(
                    enabled
                        ? $t({defaultMessage: "Disable web push on this device"})
                        : $t({defaultMessage: "Enable web push on this device"}),
                );
            $button.prop("disabled", false).removeClass("hide");
        }
        render();
        const toggle = async (): Promise<void> => {
            $button.prop("disabled", true);
            $status.empty();
            try {
                if (enabled) {
                    if (!(await disable(pushManager))) {
                        $status.text(
                            $t({
                                defaultMessage:
                                    "Notifications stopped on this device. The server could not confirm removal.",
                            }),
                        );
                    }
                } else {
                    await enable(pushManager, public_key);
                }
                enabled = !enabled;
            } catch {
                $status.text(failure);
            } finally {
                render();
            }
        };
        $button.off("click").on("click", () => {
            void toggle();
        });
    } catch {
        $status.text(failure);
    }
}
