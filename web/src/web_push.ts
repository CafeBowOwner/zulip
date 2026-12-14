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
    const $button = $container.find(".web-push-toggle");
    const $test_button = $container.find(".web-push-test");
    const $remove_button = $container.find(".web-push-remove");
    const $state = $container.find(".web-push-state");
    const $permission = $container.find(".web-push-permission");
    const $status = $container.find(".web-push-status");
    if (
        !window.isSecureContext ||
        !("serviceWorker" in navigator) ||
        !window.PushManager ||
        !window.Notification
    ) {
        $state.text($t({defaultMessage: "Web push is not supported in this browser."}));
        return;
    }
    $state.text($t({defaultMessage: "Checking web push registration…"}));
    try {
        let registration: ServiceWorkerRegistration;
        try {
            await navigator.serviceWorker.register("/service-worker.js");
            registration = await navigator.serviceWorker.ready;
        } catch (error) {
            const existing = await navigator.serviceWorker.getRegistration("/");
            if (
                existing?.scope !== new URL("/", window.location.href).href ||
                existing.active?.scriptURL !==
                    new URL("/service-worker.js", window.location.href).href
            ) {
                throw error;
            }
            // An expired sign-in can block script updates while local removal still works.
            registration = existing;
        }
        const {pushManager} = registration;
        const subscription = await pushManager.getSubscription();
        let browser_subscribed = subscription !== null;
        let server_subscribed: boolean | undefined;
        let public_key: string | null = null;
        try {
            const result = await update_subscription("status", subscription);
            public_key = result.public_key;
            server_subscribed = result.subscribed;
            if (public_key === null && !browser_subscribed) {
                $state.text("");
                return;
            }
            if (public_key === null) {
                $status.text($t({defaultMessage: "Web push is not configured on this server."}));
            }
        } catch {
            $status.text(
                $t({
                    defaultMessage:
                        "Could not check web push registration. Check your connection and sign in again.",
                }),
            );
        }
        let busy = false;
        function render(): void {
            $state.text(
                !browser_subscribed
                    ? $t({defaultMessage: "Web push is off on this device."})
                    : server_subscribed === true
                      ? $t({defaultMessage: "Web push is registered for this device."})
                      : server_subscribed === false
                        ? $t({
                              defaultMessage: "Web push is off for this sign-in.",
                          })
                        : $t({defaultMessage: "Web push registration could not be checked."}),
            );
            $permission.text(
                Notification.permission === "denied"
                    ? $t({
                          defaultMessage:
                              "Notifications are blocked by your browser. Allow notifications in your browser or device settings, then reopen these settings.",
                      })
                    : Notification.permission === "granted"
                      ? $t({defaultMessage: "Browser notification permission is allowed."})
                      : $t({
                            defaultMessage:
                                "Your browser will ask for notification permission when you enable web push.",
                        }),
            );
            $button
                .attr("aria-describedby", "web-push-state web-push-permission")
                .toggleClass("hide", browser_subscribed && server_subscribed !== false)
                .prop(
                    "disabled",
                    busy || public_key === null || Notification.permission === "denied",
                );
            $remove_button
                .attr("aria-describedby", "web-push-state web-push-permission")
                .toggleClass("hide", !browser_subscribed)
                .prop("disabled", busy);
            $test_button
                .toggleClass(
                    "hide",
                    !browser_subscribed ||
                        server_subscribed !== true ||
                        public_key === null ||
                        Notification.permission !== "granted",
                )
                .prop("disabled", busy);
        }
        render();
        const toggle = async (disabling: boolean): Promise<void> => {
            if (busy) {
                return;
            }
            busy = true;
            render();
            $status.empty();
            try {
                if (disabling) {
                    const removed = await disable(pushManager);
                    browser_subscribed = false;
                    server_subscribed = false;
                    if (!removed) {
                        server_subscribed = undefined;
                        $status.text(
                            $t({
                                defaultMessage:
                                    "Notifications stopped on this device. The server could not confirm removal.",
                            }),
                        );
                    }
                } else {
                    assert(public_key !== null);
                    await enable(pushManager, public_key);
                    browser_subscribed = true;
                    server_subscribed = true;
                }
            } catch {
                server_subscribed = undefined;
                try {
                    browser_subscribed = (await pushManager.getSubscription()) !== null;
                } catch {
                    // Preserve the available removal action when browser state is unavailable.
                }
                $status.text(
                    disabling
                        ? $t({
                              defaultMessage:
                                  "Could not stop web push on this device. Block notifications in your browser settings and try again.",
                          })
                        : Notification.permission !== "granted"
                          ? $t({
                                defaultMessage:
                                    "Notification permission was not granted. Allow notifications in your browser or device settings, then try again.",
                            })
                          : $t({
                                defaultMessage:
                                    "Could not enable web push. Check your connection and sign in again.",
                            }),
                );
            } finally {
                busy = false;
                render();
            }
        };
        $button.off("click").on("click", () => {
            void toggle(false);
        });
        $remove_button.off("click").on("click", () => {
            void toggle(true);
        });
        const show_test_notification = async (): Promise<void> => {
            if (
                busy ||
                !browser_subscribed ||
                server_subscribed !== true ||
                Notification.permission !== "granted"
            ) {
                render();
                return;
            }
            busy = true;
            render();
            $status.empty();
            try {
                await registration.showNotification("Zulip", {
                    body: "新しいメッセージがあります",
                    tag: "zulip-web-push-test",
                });
                $status.text(
                    $t({
                        defaultMessage:
                            "Local test notification requested. This does not test delivery from the server. Tapping it only dismisses it.",
                    }),
                );
            } catch {
                $status.text(
                    $t({
                        defaultMessage:
                            "Could not show a local test notification. Check your browser and device notification settings.",
                    }),
                );
            } finally {
                busy = false;
                render();
            }
        };
        $test_button.off("click").on("click", () => {
            void show_test_notification();
        });
    } catch {
        $state.text($t({defaultMessage: "Web push registration could not be checked."}));
        $status.text(
            $t({
                defaultMessage:
                    "Could not access web push in this browser. Check your browser permissions and try again.",
            }),
        );
    }
}
