"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const {run_test} = require("./lib/test.cjs");

run_test("worker opens only a local message link after restart", async () => {
    const script = fs.readFileSync(
        path.resolve(__dirname, "../../templates/zerver/service_worker.js"),
        "utf8",
    );
    const shown = [];
    const opened = [];
    function start_worker() {
        const handlers = {};
        const worker = {
            addEventListener(name, callback) {
                handlers[name] = callback;
            },
            registration: {
                async getNotifications() {
                    return shown;
                },
                async showNotification(title, options) {
                    shown.push({title, ...structuredClone(options)});
                },
            },
            clients: {
                async openWindow(url) {
                    opened.push(url);
                },
            },
        };
        vm.runInNewContext(script, worker);
        return handlers;
    }
    const pending = [];
    function waitUntil(promise) {
        pending.push(promise);
    }
    for (const data of [
        null,
        {},
        {message_id: -1},
        {message_id: "https://example.com"},
        {message_id: 12, url: "//example.com"},
        {message_id: 42, title: "Private sender"},
        {message_id: 42, body: "Private message"},
        {message_id: 42},
    ]) {
        start_worker().push({data: {json: () => data}, waitUntil});
    }
    await Promise.all(pending);
    start_worker().push({data: {json: () => ({message_id: 42})}, waitUntil});
    await Promise.all(pending);
    assert.deepEqual(shown, [
        {
            title: "Zulip",
            body: "新しいメッセージがあります",
            tag: "zulip-message-42",
            data: {message_id: 42},
        },
    ]);
    for (const data of [{message_id: "//example.com"}, shown[0].data]) {
        start_worker().notificationclick({notification: {data, close() {}}, waitUntil});
    }
    await Promise.all(pending);
    assert.deepEqual(opened, ["/#narrow/near/42"]);
});
