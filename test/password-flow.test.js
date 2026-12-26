// Integration test for the password-by-phone flow (Task 3 of
// Immich-Android-TV docs/architecture/oauth-scoped-pat/tasks.md).
// Spawns app.js against a stub Immich server and asserts the minted key
// carries exactly the canonical scoped permission list from permission-audit.md.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { spawn } = require('node:child_process');
const path = require('node:path');

const CANONICAL = ["album.read", "asset.download", "asset.read", "asset.update", "asset.view",
    "folder.read", "map.read", "memory.read", "partner.read", "person.read", "person.statistics"];

const AUTH_PORT = 5002;
const AUTH_HOST = `http://127.0.0.1:${AUTH_PORT}`;
const AUTH_API_KEY = 'test-auth-key';

let stub;
let stubHost;
let captured;
let appProcess;

function readBody(req) {
    return new Promise((resolve) => {
        let data = '';
        req.on('data', (c) => data += c);
        req.on('end', () => resolve(data));
    });
}

async function waitForAuthServer(timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const res = await fetch(`${AUTH_HOST}/`);
            if (res.ok) return;
        } catch { /* not up yet */ }
        await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error('auth server did not start');
}

before(async () => {
    captured = { login: null, apiKey: null };
    stub = http.createServer(async (req, res) => {
        const body = JSON.parse(await readBody(req) || '{}');
        res.setHeader('Content-Type', 'application/json');
        if (req.url === '/api/auth/login') {
            captured.login = body;
            res.end(JSON.stringify({ accessToken: 'session-token-123' }));
        } else if (req.url === '/api/api-keys') {
            captured.apiKey = { body, cookie: req.headers.cookie };
            res.end(JSON.stringify({ secret: 'test-secret', apiKey: { id: 'key-id-123', name: body.name } }));
        } else {
            res.statusCode = 404;
            res.end('{}');
        }
    });
    await new Promise((r) => stub.listen(0, '127.0.0.1', r));
    stubHost = `http://127.0.0.1:${stub.address().port}`;

    appProcess = spawn('node', ['app.js'], {
        cwd: path.join(__dirname, '..'),
        env: { ...process.env, API_KEY: AUTH_API_KEY, PORT: String(AUTH_PORT) },
        stdio: 'ignore',
    });
    await waitForAuthServer();
});

after(() => {
    appProcess?.kill();
    stub?.close();
});

test('password flow mints a key with exactly the canonical scoped permissions', async () => {
    const reg = await (await fetch(`${AUTH_HOST}/register-device`, {
        method: 'POST',
        headers: { 'x-api-key': AUTH_API_KEY, 'Content-Type': 'application/json' },
        body: JSON.stringify({deviceModel: 'MiBox 4!!'}),
    })).json();
    assert.match(reg.code, /^\d{6}$/);

    const form = new URLSearchParams({
        code: reg.code, email: 'user@example.com', password: 'secret-password', host: stubHost,
    });
    const page = await (await fetch(`${AUTH_HOST}/username`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form,
    })).text();

    assert.match(page, /Success! Created API key with name: ImmichAndroidTV-MiBox-4-/);
    assert.deepEqual(captured.login, { email: 'user@example.com', password: 'secret-password' });
    // Model is sanitized (spaces/punctuation -> '-') and the device code suffixes the name.
    assert.equal(captured.apiKey.body.name, `ImmichAndroidTV-MiBox-4-${reg.code}`);
    assert.deepEqual(captured.apiKey.body.permissions, CANONICAL);
    assert.equal(captured.apiKey.cookie, 'immich_access_token=session-token-123');

    const config = await (await fetch(`${AUTH_HOST}/config/${reg.code}`, {
        headers: { 'x-api-key': AUTH_API_KEY },
    })).json();
    assert.equal(config.status, 'SUCCESS');
    assert.deepEqual(config.configuration, { apiKey: 'test-secret', host: stubHost });

    // One-shot: second poll finds nothing.
    const again = await (await fetch(`${AUTH_HOST}/config/${reg.code}`, {
        headers: { 'x-api-key': AUTH_API_KEY },
    })).json();
    assert.equal(again.status, 'NOT_FOUND');
});

test('invalid device code mints nothing', async () => {
    captured.apiKey = null;
    const form = new URLSearchParams({
        code: '000000-x', email: 'user@example.com', password: 'secret-password', host: stubHost,
    });
    const page = await (await fetch(`${AUTH_HOST}/username`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form,
    })).text();
    assert.match(page, /Invalid code!/);
    assert.equal(captured.apiKey, null);
});
