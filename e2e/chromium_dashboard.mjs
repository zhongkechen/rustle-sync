// SPDX-License-Identifier: MPL-2.0

// Drive the real dashboard over Chromium's local DevTools pipe, not --dump-dom.
import {spawn} from "node:child_process";
import {writeFileSync} from "node:fs";
import {setTimeout as sleep} from "node:timers/promises";

const [chromium, profile, url, ...expected] = process.argv.slice(2);
const browser = spawn(chromium, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--disable-background-networking", "--disable-component-update",
    "--no-first-run", "--no-default-browser-check", "--remote-debugging-pipe",
    ...(process.platform === "darwin" ? ["--use-mock-keychain"] : []),
    "--user-data-dir=" + profile, "--no-startup-window",
], {stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], detached: process.platform !== "darwin"});
const advanced = process.env.RUSTLE_ADVANCED_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_ADVANCED_BROWSER_CASE) : null;
const roster = process.env.RUSTLE_PEER_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_PEER_BROWSER_CASE) : null;
const selective = process.env.RUSTLE_SELECTIVE_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_SELECTIVE_BROWSER_CASE) : null;
const selectiveMode = process.env.RUSTLE_SELECTIVE_MODE_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_SELECTIVE_MODE_BROWSER_CASE) : null;
const fileTree = process.env.RUSTLE_FILE_TREE_BROWSER_CASE === "1";
const addShare = process.env.RUSTLE_ADD_SHARE_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_ADD_SHARE_BROWSER_CASE) : null;
const serverPaths = process.env.RUSTLE_SERVER_PATHS_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_SERVER_PATHS_BROWSER_CASE) : null;
const folderLink = process.env.RUSTLE_FOLDER_LINK_BROWSER_CASE
    ? JSON.parse(process.env.RUSTLE_FOLDER_LINK_BROWSER_CASE) : null;
const apiKeyCase = process.env.RUSTLE_API_KEY_BROWSER_CASE || "";
const checkLanguage = process.env.RUSTLE_BROWSER_CHECK_LANGUAGE === "1";
const authStatuses = [];
const deadline = Date.now() + (advanced || roster || selective || selectiveMode || fileTree || addShare || folderLink || serverPaths ? 75_000 : 45_000);
let acceptedDialogs = 0;
let reconnectPromptOpened = false;
const outstanding = new Map();
const pageErrors = [];
let nextId = 0;
let buffer = "";
let browserLog = "";
let disconnected = null;
let sessionId;

browser.stderr.setEncoding("utf8").on("data", text => {
    browserLog = (browserLog + text).slice(-8000);
});

function disconnect(error) {
    disconnected ??= error;
    for (const callback of outstanding.values()) callback(disconnected);
}

browser.on("error", disconnect);
browser.on("exit", (code, signal) => disconnect(new Error("Chromium exited: " + (signal ?? code))));
browser.stdio[3].on("error", disconnect);
browser.stdio[4].on("error", disconnect);
browser.stdio[4].on("end", () => disconnect(new Error("Chromium closed its DevTools pipe")));
browser.stdio[4].setEncoding("utf8").on("data", chunk => {
    buffer += chunk;
    for (;;) {
        const end = buffer.indexOf("\0");
        if (end < 0) break;
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 1);
        if (!line) continue;
        let message;
        try {
            message = JSON.parse(line);
        } catch (error) {
            disconnect(error);
            return;
        }
        if (message.id) {
            outstanding.get(message.id)?.(message.error ? new Error(message.error.message) : null, message.result);
        } else if (message.sessionId === sessionId) {
            const p = message.params;
            if (apiKeyCase && message.method === "Network.responseReceived" &&
                ["/api/v2/client", "/api/v2/client/settings", "/api/v2/folders"].includes(new URL(p.response.url).pathname)) {
                authStatuses.push(p.response.status);
            } else if (advanced && message.method === "Page.javascriptDialogOpening") {
                if (p.type !== "confirm") pageErrors.push("Unexpected dialog: " + p.type);
                acceptedDialogs++;
                call("Page.handleJavaScriptDialog", {accept: true}, sessionId)
                    .catch(error => pageErrors.push(error.message));
            } else if (serverPaths && message.method === "Page.javascriptDialogOpening") {
                if (p.type !== "prompt" || p.defaultPrompt !== serverPaths.reconnectHint) {
                    pageErrors.push("Reconnect prompt did not use the server-provided directory hint");
                }
                reconnectPromptOpened = true;
                call("Page.handleJavaScriptDialog", {accept: true, promptText: serverPaths.reconnectPath}, sessionId)
                    .catch(error => pageErrors.push(error.message));
            } else if (message.method === "Runtime.exceptionThrown") {
                pageErrors.push(p.exceptionDetails.exception?.description ?? p.exceptionDetails.text);
            } else if (message.method === "Log.entryAdded" && p.entry.level === "error" &&
                       ["security", "javascript"].includes(p.entry.source)) {
                pageErrors.push(p.entry.text);
            }
        }
    }
});

function call(method, params = {}, session) {
    if (disconnected) return Promise.reject(disconnected);
    const id = ++nextId;
    return new Promise((resolve, reject) => {
        const settle = (error, result) => {
            clearTimeout(timer);
            outstanding.delete(id);
            if (error) reject(error); else resolve(result);
        };
        const timer = setTimeout(() => settle(new Error("Timed out waiting for Chromium: " + method)),
                                 Math.max(0, deadline - Date.now()));
        outstanding.set(id, settle);
        browser.stdio[3].write(JSON.stringify({id, method, params, sessionId: session}) + "\0");
    });
}

async function evaluate(expression) {
    const {result, exceptionDetails} = await call("Runtime.evaluate", {
        expression, returnByValue: true,
    }, sessionId);
    if (exceptionDetails) throw new Error("Dashboard evaluation failed: " + exceptionDetails.text);
    return result.value;
}

async function until(description, expression) {
    const end = Math.min(deadline, Date.now() + 15_000);
    while (Date.now() < end) {
        if (pageErrors.length) throw new Error(pageErrors.join("\n"));
        if (await evaluate(expression).catch(error => {
            if (/execution context was destroyed|Cannot find (?:default )?context/i.test(error.message)) return false;
            throw error;
        })) return;
        await sleep(160);
    }
    throw new Error("Dashboard timed out: " + description);
}

async function advancedWorkflow() {
    let navigationIndex = 0;
    const click = async selector => {
        const target = "document.querySelector(" + JSON.stringify(selector) + ")";
        await until("control ready", target + " && !document.querySelector('#advanced-submit').disabled");
        return evaluate(target + ".click()");
    };
    const value = (selector, input) => evaluate(
        "(() => {const e=document.querySelector(" + JSON.stringify(selector) + ");e.value=" +
        JSON.stringify(input) + ";e.dispatchEvent(new Event('change'));})()");
    const go = async origin => {
        const dest = origin + "?advanced-test=" + ++navigationIndex;
        const result = await call("Page.navigate", {url: dest}, sessionId);
        if (result.errorText) throw new Error(result.errorText);
        await until("loaded new dashboard", "location.href === " + JSON.stringify(dest) +
            " && document.readyState === 'complete' && !!document.querySelector('#btn-advanced')");
        await click("#btn-advanced");
        await until("modal ready", "document.querySelector('#advanced-status').textContent.length > 0");
    };
    const waitRole = (role, refresh = false) => until("share role " + role,
        (refresh ? "document.querySelector('#advanced-refresh').click();" : "") +
        "document.querySelector('#advanced-status').dataset.role===" + JSON.stringify(role));
    const waitRow = (container, role, refresh = false) => until("member role " + role,
        (refresh ? "document.querySelector('#advanced-refresh').click();" : "") +
        "!!document.querySelector(" + JSON.stringify("#advanced-" + container + " [data-member][data-role=" + role + "]") + ")");
    const peer = async (action, fields = {}) => {
        const response = await fetch(advanced.peerControl, {
            method: "POST", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({action, fields}),
            signal: AbortSignal.timeout(12_000),
        });
        if (!response.ok) throw new Error("Could not stage peer " + action + ": " + response.status);
        return response.json();
    };
    if (advanced.peerOwns) {
        const {id} = await peer("advanced_create", {path: advanced.ownerPath});
        const {invite} = await peer("advanced_invite", {id, role: "read", require_approval: true});
        const joinAsTarget = async path => {
            await value("#advanced-mode", "join");
            await value("#advanced-path", path);
            await value("#advanced-invite-input", invite);
            await value("#advanced-address", advanced.ownerHost + ":" + advanced.ownerPort);
            await click("#advanced-submit");
            await waitRole("pending");
            for (;;) {
                const {requests} = await peer("advanced_pending", {id});
                if (requests.length) return requests[0].id;
                if (Date.now() >= deadline) throw new Error("Peer has no request to act on");
                await sleep(100);
            }
        };
        await go(url);
        const member = await joinAsTarget(advanced.memberPath);
        const act = (action, role) => peer("advanced_set_member", {id, member, action, role});
        if (advanced.denyPending) {
            await act("deny");
            await waitRole("denied", true);
            return;
        }
        await act("approve", "read");
        await waitRole("read", true);
        if (await evaluate("!document.querySelector('#advanced-owner').classList.contains('hidden')")) {
            throw new Error("Member must not see owner actions");
        }
        await act("role", "write");
        await waitRole("write", true);
        await act("role", "read");
        await waitRole("read", true);
        await act("revoke");
        await waitRole("revoked", true);
        return;
    }
    await go(url);
    await value("#advanced-path", advanced.ownerPath);
    await click("#advanced-submit");
    await waitRole("owner");
    await click("#advanced-generate");
    await until("invitation generated", "document.querySelector('#advanced-invite-output').value.length > 0");
    const invite = await evaluate("document.querySelector('#advanced-invite-output').value");

    // The assisting member stages applications; only the target dashboard is under test.
    const join = path => peer("advanced_join", {
        path, invite, peer_host: advanced.ownerHost, remote_port: advanced.ownerPort,
    });

    await join(advanced.memberPath);
    await waitRow("requests", "pending", true);
    await click("#advanced-requests button[data-action=approve][data-role=read]");
    await waitRow("members", "read");
    await click("#advanced-members button[data-action=role][data-role=write]");
    await waitRow("members", "write");
    await click("#advanced-members button[data-action=role][data-role=read]");
    await waitRow("members", "read");
    await click("#advanced-members button[data-action=revoke]");
    await waitRow("members", "revoked");
    await join(advanced.deniedPath);
    await waitRow("requests", "pending", true);
    await click("#advanced-requests button[data-action=deny]");
    await until("denied request removed", "!document.querySelector('#advanced-requests [data-member]')");
    if (acceptedDialogs !== 3) throw new Error("Promotion, revocation and denial must require confirmation");
}

async function peerRosterWorkflow() {
    const row = id => `document.querySelector('#peers-list tr[data-peer-id="${id}"]')`;
    async function openPeers(folder) {
        const name = JSON.stringify(folder);
        await until("folder to appear on dashboard", `[...document.querySelectorAll('.folder-name')]
            .some(el => el.textContent === ${name})`);
        await evaluate(`[...document.querySelectorAll('.folder-name')]
            .find(el => el.textContent === ${name})
            .closest('.folder-row').querySelector('.folder-actions .btn:last-child').click()`);
        await evaluate(`document.querySelector('[data-detail-tab="peers"]').click()`);
    }
    await openPeers(roster.folder);
    const laptop = row(roster.peer);
    const other = row(roster.other);
    const unnamed = row(roster.unnamed);
    const counts = `document.querySelectorAll('#peers-list tbody tr').length === 3 && !${row(roster.outside)}`;
    const short = `${roster.unnamed.slice(0, 10)}…${roster.unnamed.slice(-6)}`;
    await until("two named devices and an unnamed fallback", `(${counts}) && ${laptop} &&
        ${laptop}.cells[0].textContent === 'Laptop' && ${other}.cells[0].textContent === 'Laptop' &&
        ${unnamed}.cells[0].textContent === ${JSON.stringify(short)} &&
        ${laptop}.cells[1].textContent === '在线'`);
    await evaluate(`window.rosterRow = ${laptop}`);
    writeFileSync(roster.signal, "online");
    await until("same row becomes offline without reopening", `(${counts}) &&
        ${laptop} === window.rosterRow && ${laptop}.cells[0].textContent === 'Laptop' &&
        ${laptop}.cells[1].textContent === '离线'`);
    writeFileSync(roster.signal, "offline");
    await until("same row comes back online", `(${counts}) &&
        ${laptop} === window.rosterRow && ${laptop}.cells[1].textContent === '在线'`);
    await evaluate(`(() => {
        const original = window.fetch;
        window.fetch = (...args) => {
            if (args[0] !== '/api/v2/folders/' + ${JSON.stringify(roster.fid)} + '/peers') return original(...args);
            window.fetch = original;
            return Promise.reject(new Error('fixture network failure'));
        };
    })()`);
    await until("fetch failure is not an empty roster", `!document.querySelector('#peers-error').classList.contains('hidden') &&
        document.querySelector('#peers-error').textContent.includes('fixture network failure') && (${counts})`);
    await evaluate(`document.querySelector('[data-close="modal-detail"]').click()`);
    await openPeers(roster.emptyFolder);
    await until("empty share has no peers and no stale error", `document.querySelector('#peers-error').classList.contains('hidden') &&
        document.querySelector('#peers-list .peers-empty')?.textContent === '暂无已知对端记录' &&
        document.querySelectorAll('#peers-list tbody tr').length === 0`);
}

async function serverPathsWorkflow() {
    await until("connected dashboard settings", `[...document.querySelectorAll('.folder-row')]
        .some(row => row.querySelector('.folder-name')?.textContent === ${JSON.stringify(serverPaths.name)})`);
    await evaluate(`document.querySelector('#btn-add-folder').click()`);
    await until("add share path hint comes from server", `document.querySelector('#add-path').placeholder ===
        ${JSON.stringify(serverPaths.addHint)} && document.querySelector('#add-path').value === ""`);
    await evaluate(`document.querySelector('#modal-add [data-close="modal-add"]').click()`);
    await until("add share modal closed", `document.querySelector('#modal-add').classList.contains('hidden')`);
    await evaluate(`[...document.querySelectorAll('.folder-row')]
        .find(row => row.querySelector('.folder-name')?.textContent === ${JSON.stringify(serverPaths.name)})
        .querySelector('.folder-actions .primary').click()`);
    await until("explicit existing path reconnected", `[...document.querySelectorAll('.folder-row')]
        .some(row => row.querySelector('.folder-name')?.textContent === ${JSON.stringify(serverPaths.name)}
            && row.querySelector('.folder-path')?.textContent === ${JSON.stringify(serverPaths.reconnectPath)})`);
    if (!reconnectPromptOpened) throw new Error("Expected a real reconnect path prompt");
}

async function addShareWorkflow() {
    const field = id => `document.getElementById(${JSON.stringify(id)})`;
    await until("dashboard ready", `document.readyState === "complete" && !!${field("btn-add-folder")}`);
    await evaluate(`document.querySelector('#btn-add-folder').click()`);
    await until("add share modal open", `!document.querySelector('#modal-add').classList.contains('hidden')`);
    const modes = await evaluate(`[...document.querySelector('#add-key-mode').options].map(option => option.value)`);
    if (JSON.stringify(modes) !== JSON.stringify(["D", "G", "A"])) {
        throw new Error("Add share mode selector must offer D, G and A only");
    }
    await evaluate(`document.querySelector('#modal-add [data-close="modal-add"]').click()`);
    await until("add share modal closed", `document.querySelector('#modal-add').classList.contains('hidden')`);
    for (const entry of addShare) {
        await evaluate(`document.querySelector('#btn-add-folder').click()`);
        await until("add share form ready", `!document.querySelector('#modal-add').classList.contains('hidden')`);
        await evaluate(`(() => {
            document.querySelector('#add-key-mode').value = ${JSON.stringify(entry.mode)};
            document.querySelector('#add-key-mode').dispatchEvent(new Event('change'));
            document.querySelector('#add-path').value = ${JSON.stringify(entry.path)};
            document.querySelector('#add-lan').checked = false;
            document.querySelector('#form-add-folder').requestSubmit();
        })()`);
        await until("created share opened", `document.querySelector('#modal-add').classList.contains('hidden') &&
            !document.querySelector('#modal-detail').classList.contains('hidden')`);
        await evaluate(`document.querySelector('[data-close="modal-detail"]').click()`);
        await until("detail closed", `document.querySelector('#modal-detail').classList.contains('hidden')`);
        await until("created share listed", `[...document.querySelectorAll('.folder-name')]
            .some(el => el.textContent === ${JSON.stringify(entry.name)})`);
    }
}

async function selectiveImport() {
    const field = id => `document.getElementById(${JSON.stringify(id)})`;
    const row = name => `[...document.querySelectorAll('.folder-name')].some(e => e.textContent === ${JSON.stringify(name)})`;
    for (const [index, entry] of selective.entries()) {
        const input = JSON.stringify(entry);
        await until("import controls ready", `document.readyState === "complete" && !!${field("btn-add-folder")}`);
        await evaluate(`(() => {
            const fixture = ${input};
            const original = window.fetch;
            window.fetch = async (...args) => {
                if (args[0] !== '/api/v2/folders' || args[1]?.method !== 'POST') return original(...args);
                window.fetch = original;
                const request = JSON.parse(args[1].body);
                const response = await original(...args);
                const {data} = await response.clone().json();
                window.importModes = [request.selectivesync, data?.selectivesync, response.status];
                return response;
            };
            document.querySelector('#btn-add-folder').click();
            document.querySelector('[data-add-mode="join"]').click();
            for (const [element, value] of Object.entries({
                'add-name': fixture.name, 'add-secret': fixture.key,
                'add-hosts': fixture.host, 'add-path': fixture.path,
            })) {
                const control = document.getElementById(element);
                control.value = value;
                control.dispatchEvent(new Event('input'));
            }
            for (const flag of ['lan', 'dht', 'tracker', 'relay']) {
                document.getElementById('add-' + flag).checked = false;
            }
            document.getElementById('add-selective').checked = fixture.enabled;
            document.getElementById('form-add-folder').requestSubmit();
        })()`);
        await until("create response received", "Array.isArray(window.importModes)");
        const [requested, confirmed, status] = await evaluate("window.importModes");
        if (requested !== entry.enabled || confirmed !== entry.enabled) {
            throw new Error(`Share mode mismatch for ${entry.name}: request=${requested}, response=${confirmed}, HTTP ${status}`);
        }
        await until("imported share listed", row(entry.name));
        const expected = JSON.stringify(entry.enabled ? "选择性同步" : "完整同步");
        const mode = `${field("detail-sync-mode")}?.textContent === ${expected}`;
        await until("share details show the actual mode", `${field("detail-title")}.textContent === ${JSON.stringify(entry.name)} && ${mode}`);
        const destination = url + "?reload=" + index;
        const result = await call("Page.navigate", {url: destination}, sessionId);
        if (result.errorText) throw new Error(result.errorText);
        await until("imported share listed after reload", `location.href === ${JSON.stringify(destination)} && document.readyState === "complete" && ${row(entry.name)}`);
        await evaluate(`[...document.querySelectorAll('.folder-name')].find(e => e.textContent === ${JSON.stringify(entry.name)}).closest('.folder-row').querySelector('.folder-actions button:last-child').click()`);
        await until("share details show the same mode after reload", `${field("detail-title")}.textContent === ${JSON.stringify(entry.name)} && ${mode}`);
        await evaluate(`document.querySelector('[data-close="modal-detail"]').click()`);
    }
}

async function selectiveModeWorkflow() {
    for (const entry of selectiveMode) {
        const english = !entry.enabled;
        await until("language selector ready", "!!document.querySelector('#lang-select')");
        await evaluate(`(() => {
            const control = document.querySelector('#lang-select');
            control.value = "${english ? "en" : "zh-CN"}";
            control.dispatchEvent(new Event("change"));
        })()`);
        const name = JSON.stringify(entry.name);
        const row = `[...document.querySelectorAll('.folder-name')].find(e => e.textContent === ${name})`;
        await until("share listed", `!!${row}`);
        await evaluate(`${row}.closest('.folder-row').querySelector('.folder-actions button:last-child').click()`);
        const mode = "document.querySelector('#pref-selective')";
        const ready = `document.querySelector('#detail-title').textContent === ${name} && ${mode} && !${mode}.disabled`;
        await until("editable share mode", ready);
        const initial = await evaluate(`${mode}.checked`);
        if (initial === entry.enabled) throw new Error("Initial selective sync mode is incorrect");
        await evaluate(`${mode}.click(); document.querySelector('#pref-priority').value = '2'; document.querySelector('#form-prefs').requestSubmit()`);
        const expected = JSON.stringify(entry.enabled ? "选择性同步" : "Full sync");
        const confirmed = `${ready} && ${mode}.checked === ${entry.enabled} && document.querySelector('#detail-sync-mode').textContent === ${expected}`;
        await until("updated sync mode shown", confirmed);
        await evaluate(`document.querySelector('[data-close="modal-detail"]').click()`);
        const navigation = await call("Page.navigate", {url: url + "?mode=" + encodeURIComponent(entry.name)}, sessionId);
        if (navigation.errorText) throw new Error(navigation.errorText);
        await until("share listed after reload", `!!${row}`);
        await evaluate(`${row}.closest('.folder-row').querySelector('.folder-actions button:last-child').click()`);
        await until("updated sync mode restored after reload", confirmed);
        await evaluate(`document.querySelector('[data-close="modal-detail"]').click()`);
    }
}

async function folderLinkJoin() {
    const field = id => `document.getElementById(${JSON.stringify(id)})`;
    await until("join controls ready", `document.readyState === "complete" && !!${field("btn-add-folder")}`);
    await evaluate(`(() => {
        const fixture = ${JSON.stringify(folderLink)};
        const original = window.fetch;
        window.fetch = async (...args) => {
            if (args[0] !== '/api/v2/folders' || args[1]?.method !== 'POST') return original(...args);
            window.fetch = original;
            const request = JSON.parse(args[1].body);
            const response = await original(...args);
            window.folderLinkJoin = {
                secret: request.secret, link: request.link ?? null,
                known_hosts: request.known_hosts, status: response.status,
            };
            return response;
        };
        document.querySelector('#btn-add-folder').click();
        document.querySelector('[data-add-mode="join"]').click();
        for (const [element, value] of Object.entries({
            'add-secret': fixture.link, 'add-path': fixture.path,
        })) {
            const control = document.getElementById(element);
            control.value = value;
            control.dispatchEvent(new Event('input'));
        }
        document.getElementById('add-hosts').value = '';
        for (const flag of ['lan', 'dht', 'tracker', 'relay']) {
            document.getElementById('add-' + flag).checked = false;
        }
        document.getElementById('form-add-folder').requestSubmit();
    })()`);
    await until("join response received", "window.folderLinkJoin && typeof window.folderLinkJoin.status === 'number'");
    const posted = await evaluate("window.folderLinkJoin");
    if (posted.secret !== folderLink.link || posted.link !== null) {
        throw new Error("Join form did not send the pasted folder link in secret");
    }
    if (!Array.isArray(posted.known_hosts) || posted.known_hosts.length !== 0) {
        throw new Error("Join form did not send an empty known_hosts list");
    }
    if (posted.status !== 200) {
        throw new Error("Join by folder link returned HTTP " + posted.status);
    }
    await until("joined share listed", `[...document.querySelectorAll('.folder-name')].some(e => e.textContent === ${JSON.stringify(folderLink.name)})`);
}

async function fileTreeWorkflow() {
    const row = path => `[...document.querySelectorAll("#files-list tr")].find(e => e.dataset.filePath === ${JSON.stringify(path)})`;
    const action = (path, selector) => `${row(path)}?.querySelector(${JSON.stringify(selector)})`;
    const has = path => `!!${row(path)}`;
    const click = async control => {
        await until("browser control is ready: " + control, `!!(${control})`);
        await evaluate(`(${control}).click()`);
    };
    const open = async name => {
        await click(`[...document.querySelectorAll(".folder-name")].find(e => e.textContent === ${JSON.stringify(name)})?.closest(".folder-row").querySelector(".folder-actions button:last-child")`);
        await until("selected share detail", `document.querySelector("#detail-title").textContent === ${JSON.stringify(name)}`);
        await click(`document.querySelector('[data-detail-tab="files"]')`);
    };
    const query = value => evaluate(`(() => {
        const input = document.querySelector("#file-search");
        input.value = ${JSON.stringify(value)};
        input.dispatchEvent(new Event("input"));
    })()`);
    await open("Tree fixture");
    await until("only root rows visible", `${has("alpha")} && ${has("beta")} && ${has("root.txt")} && !(${has("alpha/nested")})`);
    await click(action("alpha", ".file-expand"));
    await click(action("alpha/nested", ".file-expand"));
    await until("expanded nested file", `${has("alpha/nested/report.txt")} && !(${has("beta/report.txt")})`);
    await click(action("alpha", ".file-expand"));
    await until("collapsing hides descendants", `!(${has("alpha/nested")}) && !(${has("alpha/nested/report.txt")})`);
    await click(action("alpha", ".file-expand"));
    await until("reopening restores nested expansion", has("alpha/nested/report.txt"));
    await query("beta/report");
    await until("search shows only the matching path and its ancestors",
        `${has("beta")} && ${has("beta/report.txt")} && !(${has("alpha")})`);
    await query("");
    await until("clearing search restores expansion", `${has("alpha/nested/report.txt")} && !(${has("beta/report.txt")})`);
    await click(action("beta", ".file-expand"));
    await until("duplicate names distinguished by full relative path",
        `${row("alpha/nested/report.txt")}?.cells[0].textContent === "report.txt" &&
          ${row("beta/report.txt")}?.cells[0].title === "beta/report.txt"`);
    await click('document.querySelector("#btn-reload-files")');
    await until("refresh keeps expansion and browsing does not select files",
        `${action("alpha/nested/report.txt", "button")}?.textContent === "下载" &&
          ${action("beta/report.txt", "button")}?.textContent === "下载"`);
    await click(action("beta/report.txt", "button"));
    await until("only the chosen row selected after refresh",
        `${action("beta/report.txt", "button")}?.textContent === "取消下载" &&
          ${action("alpha/nested/report.txt", "button")}?.textContent === "下载"`);
    await click(`document.querySelector('[data-close="modal-detail"]')`);
    await open("Another fixture");
    await until("expansion is separate across shares", `${has("alpha")} && !(${has("alpha/nested")})`);
}

async function apiKeyWorkflow() {
    const visible = '!document.querySelector("#modal-auth")?.classList.contains("hidden")';
    const loaded = 'document.querySelector("#device-name")?.textContent === "ApiKeyBrowserFixture"';
    const noStoredKey = 'sessionStorage.getItem("rustle_sync_api_key") === null && localStorage.getItem("rustle_sync_api_key") === null';
    const noCredentialsSaved = async () => {
        if (!(await evaluate(noStoredKey))) throw new Error("API key must not be in browser storage");
    };
    const navigate = async destination => {
        const navigation = await call("Page.navigate", {url: destination}, sessionId);
        if (navigation.errorText) throw new Error(navigation.errorText);
        await until("dashboard loaded", `location.href === ${JSON.stringify(destination)} && document.readyState === "complete" && !!document.querySelector("#modal-auth")`);
    };
    const submit = async (key, expectedStatus) => {
        const previous = authStatuses.length;
        await evaluate(`(() => {
            document.querySelector("#auth-apikey").value = ${JSON.stringify(key)};
            document.querySelector("#form-auth").requestSubmit();
        })()`);
        // Real responses for the three parallel dashboard reads, not mocks.
        while (authStatuses.slice(previous).filter(status => status === expectedStatus).length < 3) {
            if (Date.now() >= deadline) throw new Error("Timed out checking API-key authentication response");
            await sleep(100);
        }
        await until("credential input cleared", 'document.querySelector("#auth-apikey").value === ""');
        await noCredentialsSaved();
    };
    await call("Page.enable", {}, sessionId);
    await call("Network.enable", {}, sessionId);
    // Simulate upgrading from the old dashboard in an existing tab.
    const {identifier} = await call("Page.addScriptToEvaluateOnNewDocument", {
        source: `sessionStorage.setItem("rustle_sync_api_key", ${JSON.stringify(apiKeyCase)})`,
    }, sessionId);
    await navigate(url);
    await call("Page.removeScriptToEvaluateOnNewDocument", {identifier}, sessionId);
    await until("initial auth decision", `(${visible}) || (${loaded})`);
    await noCredentialsSaved();
    await until("legacy stored key ignored", visible);
    while (authStatuses.filter(status => status === 401).length < 3) {
        if (Date.now() >= deadline) throw new Error("Unauthenticated dashboard did not reject requests");
        await sleep(100);
    }
    await submit("invalid-fixture-key", 401);
    await until("wrong credential rejected", visible);
    await submit(apiKeyCase, 200);
    await until("valid credential used without storage", `(${loaded}) && !(${visible})`);
    await navigate(url + "?reload-api-key=1");
    await until("reload requires new authentication", visible);
    await noCredentialsSaved();
    await submit(apiKeyCase, 200);
    await until("dashboard reauthenticated", `(${loaded}) && !(${visible})`);
}

async function setBrowserLanguage(language) {
    // Chromium may inherit an English or a Chinese system locale on CI.
    // Explicitly set the browser language, rather than the application's preference.
    await call("Network.setUserAgentOverride", {
        userAgent: await evaluate("navigator.userAgent"), acceptLanguage: language,
    }, sessionId);
}

async function languageWorkflow() {
    const state = lang => `document.documentElement?.lang === ${JSON.stringify(lang)} && ` +
        `document.querySelector('#lang-select')?.value === ${JSON.stringify(lang)}`;
    const net = "document.querySelector('#stat-net-extra')?.textContent";
    const englishLabel = String.raw`/^DHT :\d+ \(0 nodes\) · Compression: Off$/.test(${net})`;
    const chineseLabel = String.raw`/^DHT :\d+ \(0 节点\) · 流压缩: 关闭$/.test(${net})`;
    const select = async lang => evaluate(`(() => {
        const control = document.querySelector('#lang-select');
        control.value = ${JSON.stringify(lang)};
        control.dispatchEvent(new Event('change'));
    })()`);
    await until("fresh English browser uses English and translates both status fragments",
        `navigator.language.toLowerCase().startsWith('en') && ${state('en')} && ${englishLabel}`);
    await select("zh-CN");
    await until("language selector restores Chinese", `${state('zh-CN')} && ${chineseLabel}`);
    const destination = url + "?language=reload";
    const result = await call("Page.navigate", {url: destination}, sessionId);
    if (result.errorText) throw new Error(result.errorText);
    await until("stored Chinese preference overrides browser English after reload",
        `location.href === ${JSON.stringify(destination)} && navigator.language.toLowerCase().startsWith('en') && ${state('zh-CN')} && ${chineseLabel}`);
}

let lastText = "";
try {
    const {targetId} = await call("Target.createTarget", {url: "about:blank"});
    ({sessionId} = await call("Target.attachToTarget", {targetId, flatten: true}));
    await call("Runtime.enable", {}, sessionId);
    await call("Log.enable", {}, sessionId);
    // Existing workflows assert the original Chinese labels. Keep their browser
    // locale deterministic; the smoke workflow separately exercises English.
    await setBrowserLanguage(checkLanguage ? "en-US" : "zh-CN");
    if (advanced) {
        await call("Page.enable", {}, sessionId);
        await advancedWorkflow();
        if (pageErrors.length) throw new Error(pageErrors.join("\n"));
        console.log("Advanced sharing browser lifecycle passed.");
    } else if (apiKeyCase) {
        await apiKeyWorkflow();
        if (pageErrors.length) throw new Error(pageErrors.join("\n"));
        console.log("API-key memory-only browser lifecycle passed.");
    } else {
        const navigation = await call("Page.navigate", {url}, sessionId);
        if (navigation.errorText) throw new Error(navigation.errorText);
        if (checkLanguage) await languageWorkflow();
        if (roster) await peerRosterWorkflow();
        if (selective) await selectiveImport();
        if (selectiveMode) await selectiveModeWorkflow();
        if (folderLink) await folderLinkJoin();
        if (fileTree) await fileTreeWorkflow();
        if (addShare) await addShareWorkflow();
        if (serverPaths) {
            await call("Page.enable", {}, sessionId);
            await serverPathsWorkflow();
        }
        while (Date.now() < deadline) {
            const evaluated = await call("Runtime.evaluate", {
                expression: "document.body?.innerText ?? ''", returnByValue: true,
            }, sessionId).catch(error => {
                // Navigation may replace the execution context between command and response.
                if (/execution context was destroyed|Cannot find (?:default )?context/i.test(error.message)) return null;
                throw error;
            });
            lastText = evaluated?.result?.value ?? lastText;
            if (pageErrors.length || expected.every(text => lastText.includes(text))) break;
            await sleep(100);
        }
        if (pageErrors.length) throw new Error("Dashboard browser errors:\n" + pageErrors.join("\n"));
        const missing = expected.filter(text => !lastText.includes(text));
        if (missing.length) throw new Error("Dashboard did not render: " + missing.join(", "));
        if (process.env.RUSTLE_BROWSER_CHECK_DIAGNOSTICS === "1") {
            // Exercise the native launcher's one-click deep link as well as
            // the live diagnostics workflow.
            await evaluate("location.hash = '#diagnostics'");
            await until("diagnostics opens from the launcher fragment",
                "!document.querySelector('#modal-diagnostics').classList.contains('hidden') && location.hash === ''");
            await until("diagnostics history and session rendering",
                "document.querySelector('#diagnostics-history').textContent.includes('Folder added') && " +
                "document.querySelector('#diagnostics-session').textContent.includes('已结束的同步隧道')");
            await evaluate(`(() => {
                const original = window.fetch;
                window.fetch = (...args) => {
                    if (!String(args[0]).startsWith("/api/v2/client/history?")) return original(...args);
                    window.fetch = original;
                    return new Promise(resolve => {
                        window.releaseDiagnosticHistory = () => resolve(original(...args));
                    });
                };
            })()`);
            await until("refresh held while changing the filter",
                "!!window.releaseDiagnosticHistory || (document.querySelector('#diagnostics-refresh').click(), false)");
            await evaluate("document.querySelector('#diagnostics-query').value='no matching fixture';" +
                "document.querySelector('#diagnostics-filter').requestSubmit();" +
                "window.releaseDiagnosticHistory()");

            await until("filtered diagnostics history",
                "document.querySelector('#diagnostics-history').textContent.includes('无匹配历史')");
        }
        if (pageErrors.length) throw new Error(pageErrors.join("\n"));
        console.log("Dashboard rendered all expected content without JavaScript or CSP errors.");
    }
} catch (error) {
    console.error(error.message);
    if (lastText) console.error("Rendered page:\n" + lastText.slice(-2500));
    if (browserLog) console.error("Chromium stderr:\n" + browserLog);
    process.exitCode = 1;
} finally {
    if (browser.pid) {
        try {
            if (process.platform === "darwin") browser.kill("SIGKILL");
            else process.kill(-browser.pid, "SIGKILL");
        } catch (error) {
            if (error.code !== "ESRCH" && error.code !== "EPERM") throw error;
        }
    }
    // Browser helpers on macOS can inherit stderr even after the parent
    // has been killed. Closing our read end prevents a post-test pipe hang.
    browser.stderr.destroy();
    browser.stdio[3].destroy();
    browser.stdio[4].destroy();
}
