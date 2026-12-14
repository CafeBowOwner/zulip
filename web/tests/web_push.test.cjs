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

function mock_settings(
    override,
    {permission = "default", subscribed = false, registered = false} = {},
) {
    const $container = $("#panel");
    const elements = {};
    for (const name of ["toggle", "test", "remove", "state", "permission", "status"]) {
        const $element = $(`#${name}`);
        $container.set_find_results(`.web-push-${name}`, $element);
        if (["toggle", "test", "remove"].includes(name)) {
            $element.addClass("hide");
        }
        elements[name] = $element;
    }
    const $label = $("#label").text("Enable web push on this device");
    elements.toggle.set_find_results(".action-button-label", $label);
    const model = {
        permission,
        subscribed,
        registered,
        key: "key",
        expired: false,
        shown: [],
        requests: [],
        prompts: 0,
    };
    const subscription = {
        endpoint: "https://example.com/push",
        async unsubscribe() {
            model.subscribed = false;
            return true;
        },
    };
    const manager = {
        getSubscription: async () => (model.subscribed ? subscription : null),
        async subscribe() {
            model.subscribed = true;
            return subscription;
        },
    };
    override(window, "isSecureContext", true);
    override(window, "PushManager", {});
    override(window, "Notification", {
        get permission() {
            return model.permission;
        },
        async requestPermission() {
            model.prompts += 1;
            return model.permission;
        },
    });
    const registration = {
        pushManager: manager,
        async showNotification(title, options) {
            model.shown.push({title, options});
        },
    };
    override(navigator, "serviceWorker", {
        register: async (path) => assert.equal(path, "/service-worker.js"),
        ready: Promise.resolve(registration),
    });
    override(global, "fetch", async (_url, {body}) => {
        const operation = body.get("operation");
        model.requests.push(operation);
        if (model.expired) {
            return {ok: false};
        }
        if (operation === "register") {
            model.registered = true;
        } else if (operation === "unregister") {
            model.registered = false;
        }
        return {
            ok: true,
            json: async () => ({
                result: "success",
                public_key: model.key,
                subscribed: model.registered,
            }),
        };
    });
    return {$container, $label, ...elements, model, manager, registration};
}

run_test("explicit registration and permission states without prompting", async ({override}) => {
    const ui = mock_settings(override);
    await web_push.set_up(ui.$container);
    assert.equal(ui.state.text(), "translated: Web push is off on this device.");
    assert.match(ui.permission.text(), /will ask for notification permission/);
    assert.equal(ui.model.prompts, 0);
    assert.equal(ui.test.hasClass("hide"), true);
    ui.model.permission = "granted";
    ui.toggle.get_on_handler("click")();
    await clock.tickAsync(0);
    assert.equal(ui.state.text(), "translated: Web push is registered for this device.");
    assert.equal(ui.permission.text(), "translated: Browser notification permission is allowed.");
    assert.equal(ui.remove.hasClass("hide"), false);
    assert.equal(ui.remove.prop("disabled"), false);
    assert.equal(ui.test.hasClass("hide"), false);
    ui.remove.get_on_handler("click")();
    await clock.tickAsync(0);
    assert.equal(ui.state.text(), "translated: Web push is off on this device.");
    assert.match(ui.$label.text(), /Enable web push/);
    assert.equal(ui.test.hasClass("hide"), true);
});

run_test(
    "blocked permission remains distinct from registered state and allows removal",
    async ({override}) => {
        const ui = mock_settings(override, {
            permission: "denied",
            subscribed: true,
            registered: true,
        });
        await web_push.set_up(ui.$container);
        assert.equal(ui.state.text(), "translated: Web push is registered for this device.");
        assert.match(ui.permission.text(), /blocked by your browser/);
        assert.equal(ui.remove.prop("disabled"), false);
        assert.equal(ui.test.hasClass("hide"), true);
        ui.remove.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.equal(ui.model.subscribed, false);
        assert.equal(ui.model.prompts, 0);
        assert.equal(ui.toggle.prop("disabled"), true);
        assert.equal(ui.state.text(), "translated: Web push is off on this device.");
    },
);

run_test(
    "expired status request preserves local disable and truthful off state",
    async ({override}) => {
        const ui = mock_settings(override, {
            permission: "granted",
            subscribed: true,
            registered: true,
        });
        ui.model.expired = true;
        await web_push.set_up(ui.$container);
        assert.equal(ui.state.text(), "translated: Web push registration could not be checked.");
        assert.match(ui.status.text(), /sign in again/);
        assert.equal(ui.remove.hasClass("hide"), false);
        assert.equal(ui.remove.prop("disabled"), false);
        ui.remove.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.equal(ui.model.subscribed, false);
        assert.equal(ui.state.text(), "translated: Web push is off on this device.");
        assert.match(ui.status.text(), /server could not confirm removal/);
    },
);

run_test(
    "stale browser subscription can be registered again or removed without reloading",
    async ({override}) => {
        const ui = mock_settings(override, {permission: "granted", subscribed: true});
        await web_push.set_up(ui.$container);
        assert.equal(ui.state.text(), "translated: Web push is off for this sign-in.");
        assert.match(ui.$label.text(), /Enable web push/);
        assert.equal(ui.remove.hasClass("hide"), false);
        ui.toggle.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.equal(ui.model.registered, true);
        assert.equal(ui.model.prompts, 1);
        assert.equal(ui.toggle.hasClass("hide"), true);
        ui.model.registered = false;
        await web_push.set_up(ui.$container);
        ui.remove.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.equal(ui.model.subscribed, false);
        assert.match(ui.$label.text(), /Enable web push/);
        assert.equal(ui.toggle.prop("disabled"), false);
    },
);

run_test("permission refusal has guidance and does not register", async ({override}) => {
    const ui = mock_settings(override);
    await web_push.set_up(ui.$container);
    ui.toggle.get_on_handler("click")();
    await clock.tickAsync(0);
    assert.match(ui.status.text(), /permission was not granted/);
    assert.deepEqual(ui.model.requests, ["status"]);
    assert.equal(ui.state.text(), "translated: Web push is off on this device.");
});

run_test(
    "local test uses only generic browser notification and no server request",
    async ({override}) => {
        const ui = mock_settings(override, {
            permission: "granted",
            subscribed: true,
            registered: true,
        });
        await web_push.set_up(ui.$container);
        ui.test.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.deepEqual(ui.model.shown, [
            {
                title: "Zulip",
                options: {body: "新しいメッセージがあります", tag: "zulip-web-push-test"},
            },
        ]);
        assert.deepEqual(ui.model.requests, ["status"]);
        assert.equal(ui.model.prompts, 0);
        assert.match(ui.status.text(), /does not test delivery from the server/);
        ui.model.permission = "denied";
        ui.test.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.equal(ui.model.shown.length, 1);
        assert.equal(ui.test.hasClass("hide"), true);
    },
);

run_test("local test failure and pending state preserve opt-out", async ({override}) => {
    const ui = mock_settings(override, {permission: "granted", subscribed: true, registered: true});
    const {promise, reject: reject_test} = Promise.withResolvers();
    ui.registration.showNotification = () => promise;
    await web_push.set_up(ui.$container);
    ui.test.get_on_handler("click")();
    assert.equal(ui.remove.prop("disabled"), true);
    ui.remove.get_on_handler("click")();
    assert.deepEqual(ui.model.requests, ["status"]);
    reject_test(new Error("Browser failure"));
    await clock.tickAsync(0);
    assert.match(ui.status.text(), /Could not show a local test/);
    assert.equal(ui.remove.prop("disabled"), false);
    assert.equal(ui.model.subscribed, true);
});

run_test(
    "unconfigured server keeps controls hidden without local subscription",
    async ({override}) => {
        const ui = mock_settings(override);
        ui.model.key = null;
        await web_push.set_up(ui.$container);
        assert.equal(ui.state.text(), "");
        assert.equal(ui.model.prompts, 0);
        ui.model.subscribed = true;
        await web_push.set_up(ui.$container);
        assert.match(ui.status.text(), /not configured on this server/);
        assert.equal(ui.remove.hasClass("hide"), false);
        assert.equal(ui.remove.prop("disabled"), false);
    },
);

run_test("unsupported browser state is explicit", async ({override}) => {
    const optional_override = (object, key, value) => override(object, key, value, {unused: false});
    const ui = mock_settings(optional_override);
    override(window, "isSecureContext", false);
    await web_push.set_up(ui.$container);
    assert.equal(ui.state.text(), "translated: Web push is not supported in this browser.");
    assert.deepEqual(ui.model.requests, []);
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

run_test(
    "blocked script refresh retains only the intended local worker for opt-out",
    async ({override}) => {
        const ui = mock_settings(override, {
            permission: "denied",
            subscribed: true,
            registered: true,
        });
        override(window, "location", {href: "https://zulip.example/"});
        ui.registration.scope = "https://zulip.example/";
        ui.registration.active = {scriptURL: "https://zulip.example/service-worker.js"};
        navigator.serviceWorker.register = async () => {
            throw new Error("Access redirect");
        };
        navigator.serviceWorker.getRegistration = async (scope) => {
            assert.equal(scope, "/");
            return ui.registration;
        };
        ui.model.expired = true;
        await web_push.set_up(ui.$container);
        assert.equal(ui.remove.hasClass("hide"), false);
        assert.equal(ui.remove.prop("disabled"), false);
        ui.remove.get_on_handler("click")();
        await clock.tickAsync(0);
        assert.equal(ui.model.subscribed, false);
        assert.equal(ui.model.prompts, 0);
    },
);

run_test("unrelated local worker is not used after script refresh fails", async ({override}) => {
    const optional_override = (object, key, value) => override(object, key, value, {unused: false});
    const ui = mock_settings(optional_override, {subscribed: true});
    override(window, "location", {href: "https://zulip.example/"});
    navigator.serviceWorker.register = async () => {
        throw new Error("Access redirect");
    };
    navigator.serviceWorker.getRegistration = async () => ({
        scope: "https://zulip.example/",
        active: {scriptURL: "https://zulip.example/other-worker.js"},
    });
    await web_push.set_up(ui.$container);
    assert.match(ui.status.text(), /Could not access web push/);
    assert.equal(ui.remove.hasClass("hide"), true);
    assert.deepEqual(ui.model.requests, []);
});

run_test("enable action never changes to disable when permission changes", async ({override}) => {
    const ui = mock_settings(override, {permission: "granted", subscribed: true});
    await web_push.set_up(ui.$container);
    ui.model.permission = "denied";
    ui.toggle.get_on_handler("click")();
    await clock.tickAsync(0);
    assert.equal(ui.model.subscribed, true);
    assert.deepEqual(ui.model.requests, ["status"]);
    assert.match(ui.status.text(), /permission was not granted/);
});
