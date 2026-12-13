"use strict";

const assert = require("node:assert/strict");

const {clock, mock_esm, zrequire} = require("./lib/namespace.cjs");
const {run_test} = require("./lib/test.cjs");
const {$} = require("./lib/zjquery.cjs");

mock_esm("../src/csrf", {csrf_token: "test-token"});
const web_push = zrequire("web_push");

run_test("subscribe with explicit permission and session authentication", async ({override}) => {
    const subscription = {endpoint: "https://example.com/push", keys: {auth: "secret"}};
    override(global, "Notification", {requestPermission: async () => "granted"});
    override(global, "fetch", async (url, options) => {
        assert.equal(url, "/json/web_push/subscription");
        assert.equal(options.mode, "same-origin");
        assert.equal(options.redirect, "error");
        assert.equal(options.headers["X-CSRFToken"], "test-token");
        assert.equal(options.body.get("operation"), "register");
        assert.deepEqual(JSON.parse(options.body.get("subscription")), subscription);
        return {
            ok: true,
            json: async () => ({result: "success", public_key: "public", subscribed: true}),
        };
    });
    await web_push.enable(
        {
            getSubscription: async () => null,
            async subscribe(options) {
                assert.deepEqual(options, {applicationServerKey: "public", userVisibleOnly: true});
                return subscription;
            },
        },
        "public",
    );
});

run_test("sign-in page cannot confirm registration", async ({override}) => {
    override(global, "Notification", {requestPermission: async () => "granted"});
    override(global, "fetch", async () => ({
        ok: true,
        json: async () => JSON.parse("<html>Sign in</html>"),
    }));
    let removed = 0;
    const subscription = {
        endpoint: "https://example.com/push",
        async unsubscribe() {
            removed += 1;
            return true;
        },
    };
    const manager = {getSubscription: async () => null, subscribe: async () => subscription};
    await assert.rejects(web_push.enable(manager, "public"), SyntaxError);
    assert.equal(removed, 1);
    await assert.rejects(
        web_push.enable({getSubscription: async () => subscription}, "public"),
        SyntaxError,
    );
    assert.equal(removed, 1);
});

run_test("expired session does not prevent local opt-out", async ({override}) => {
    override(global, "fetch", async () => ({ok: false, status: 403}));
    let removed = false;
    const subscription = {
        endpoint: "https://example.com/push",
        async unsubscribe() {
            removed = true;
            return true;
        },
    };
    assert.equal(await web_push.disable({getSubscription: async () => subscription}), false);
    assert.ok(removed);
});

run_test("per-device opt-in and opt-out", async ({override}) => {
    const $container = $("#panel");
    const $button = $("#button");
    const $label = $("#label");
    const $status = $("#status");
    $container.set_find_results(".web-push-toggle", $button);
    $container.set_find_results(".web-push-status", $status);
    $button.set_find_results(".action-button-label", $label);
    override(window, "isSecureContext", false);
    await web_push.set_up($container);
    override(window, "isSecureContext", true);
    override(window, "PushManager", {});
    let permission = "denied";
    override(window, "Notification", {requestPermission: async () => permission});
    let current = null;
    const manager = {
        getSubscription: async () => current,
        async subscribe() {
            current = {
                endpoint: "https://example.com/push",
                async unsubscribe() {
                    current = null;
                    return true;
                },
            };
            return current;
        },
    };
    override(navigator, "serviceWorker", {
        register: async (path) => assert.equal(path, "/service-worker.js"),
        ready: Promise.resolve({pushManager: manager}),
    });
    let key = null;
    let expired = false;
    override(global, "fetch", async (_url, {body}) => ({
        ok: !expired,
        json: async () => ({
            result: "success",
            public_key: key,
            subscribed: body.get("operation") === "register",
        }),
    }));
    await web_push.set_up($container);
    key = "key";
    await web_push.set_up($container);
    const click = $button.get_on_handler("click");
    assert.match($label.text(), /Enable web push/);
    click();
    await clock.tickAsync(0);
    assert.match($status.text(), /permissions/);
    permission = "granted";
    click();
    await clock.tickAsync(0);
    assert.match($label.text(), /Disable web push/);
    assert.equal($button.prop("disabled"), false);
    expired = true;
    click();
    await clock.tickAsync(0);
    assert.match($status.text(), /stopped on this device/);
    assert.equal(current, null);
    await web_push.set_up($container);
    assert.match($status.text(), /sign in again/);
});

run_test("browser opt-out fails when subscription remains active", async ({override}) => {
    const subscription = {endpoint: "https://example.com/push", unsubscribe: async () => false};
    override(global, "fetch", async () => ({ok: false}));
    await assert.rejects(
        web_push.disable({getSubscription: async () => subscription}),
        /removal failed/,
    );
    assert.equal(await web_push.disable({getSubscription: async () => null}), true);
});
