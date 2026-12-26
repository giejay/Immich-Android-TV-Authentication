// Integration test for the OAuth-by-phone flow (Task 4 of
// Immich-Android-TV docs/architecture/oauth-scoped-pat/tasks.md).
// Plays companion + phone browser against a stub Immich (authorize/callback)
// and stub IdP (/idp/auth 302s back to the companion callback with a code).
// Asserts the authorize->callback happy path, the disabled-OAuth and
// bad-state paths, and that the session token never reaches a page or the logs.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const path = require('node:path');

const AUTH_PORT = 5001;
const AUTH_HOST = `http://127.0.0.1:${AUTH_PORT}`;
const AUTH_API_KEY = 'test-auth-key';
const SENTINEL_TOKEN = 'sentinel-session-token-DO-NOT-LEAK';
const SENTINEL_SECRET = 'sentinel-minted-secret-DO-NOT-LEAK';
const CANONICAL = ["album.read", "asset.download", "asset.read", "asset.update", "asset.view",
    "folder.read", "map.read", "memory.read", "partner.read", "person.read", "person.statistics"];
const REDIRECT_URI = `${AUTH_HOST}/oauth/callback`;

let stub;
let stubHost;
let captured;
let oauthEnabled;
let mintFails;
let stubKeys;
let mintCounter;
let appProcess;
let processOutput = '';

function resetCaptured() {
    captured = {authorize: null, callback: null, callbackCalls: 0, mint: null, order: [], deleted: []};
    stubKeys = [
        {id: 'old-key-1', name: 'ImmichAndroidTV'},
        {id: 'old-key-2', name: 'ImmichAndroidTV-111111'},
        {id: 'other-app-key', name: 'SomeOtherApp'},
    ];
    mintCounter = 0;
}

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

async function registerDevice(deviceModel) {
    const reg = await (await fetch(`${AUTH_HOST}/register-device`, {
        method: 'POST',
        headers: {'x-api-key': AUTH_API_KEY, 'Content-Type': 'application/json'},
        body: JSON.stringify(deviceModel ? {deviceModel} : {}),
    })).json();
    return reg.code;
}

async function completeOAuthFlow(deviceModel) {
    const code = await registerDevice(deviceModel);
    const start = await startOAuth(code);
    assert.equal(start.status, 302);
    const idp = await fetch(start.headers.get('location'), {redirect: 'manual'});
    const page = await (await fetch(idp.headers.get('location'))).text();
    return {code, page};
}

async function pollConfig(code) {
    return (await fetch(`${AUTH_HOST}/config/${code}`, {
        headers: {'x-api-key': AUTH_API_KEY},
    })).json();
}

async function startOAuth(code) {
    return fetch(`${AUTH_HOST}/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({code, host: stubHost}),
        redirect: 'manual',
    });
}

before(async () => {
    resetCaptured();
    oauthEnabled = true;
    mintFails = false;
    stub = http.createServer(async (req, res) => {
        const url = new URL(req.url, 'http://stub');
        res.setHeader('Content-Type', 'application/json');
        if (req.url === '/api/oauth/authorize') {
            const body = JSON.parse(await readBody(req) || '{}');
            captured.authorize = body;
            if (!oauthEnabled) {
                res.statusCode = 400;
                res.end(JSON.stringify({message: 'OAuth is not enabled'}));
                return;
            }
            const idpUrl = `${stubHost}/idp/auth?redirect_uri=${encodeURIComponent(body.redirectUri)}` +
                `&state=${encodeURIComponent(body.state)}&code_challenge=${encodeURIComponent(body.codeChallenge)}`;
            res.end(JSON.stringify({url: idpUrl}));
        } else if (req.url === '/api/oauth/callback') {
            captured.order.push('callback');
            captured.callbackCalls++;
            const body = JSON.parse(await readBody(req) || '{}');
            captured.callback = body;
            const callbackUrl = new URL(body.url);
            const challenge = crypto.createHash('sha256').update(body.codeVerifier).digest('base64url');
            const valid = callbackUrl.searchParams.get('code') === 'test-oauth-code'
                && body.state === captured.authorize.state
                && callbackUrl.searchParams.get('state') === body.state
                && challenge === captured.authorize.codeChallenge;
            if (valid) {
                res.statusCode = 201;
                res.end(JSON.stringify({accessToken: SENTINEL_TOKEN, userId: 'u1'}));
            } else {
                // Real Immich answers a bad callback with 500 "Failed to finish oauth".
                res.statusCode = 500;
                res.end(JSON.stringify({message: 'Failed to finish oauth'}));
            }
        } else if (req.url === '/api/api-keys' && req.method === 'POST') {
            captured.order.push('mint');
            const body = JSON.parse(await readBody(req) || '{}');
            captured.mint = {body, authorization: req.headers.authorization};
            if (mintFails) {
                res.statusCode = 403;
                res.end(JSON.stringify({message: 'Missing required permission: apiKey.create'}));
                return;
            }
            mintCounter++;
            const id = `mint-${mintCounter}`;
            stubKeys.push({id, name: body.name});
            // v3.0.0 shape (id nested under apiKey, no flat id) — companion must parse both.
            res.statusCode = 201;
            res.end(JSON.stringify({secret: SENTINEL_SECRET, apiKey: {id, name: body.name}}));
        } else if (req.url === '/api/api-keys' && req.method === 'GET') {
            captured.order.push('listKeys');
            if (req.headers.authorization !== `Bearer ${SENTINEL_TOKEN}`) {
                res.statusCode = 401;
                res.end(JSON.stringify({message: 'unauthorized'}));
                return;
            }
            res.end(JSON.stringify(stubKeys));
        } else if (url.pathname.startsWith('/api/api-keys/') && req.method === 'DELETE') {
            const id = url.pathname.split('/').pop();
            captured.order.push(`delete:${id}`);
            captured.deleted.push(id);
            stubKeys = stubKeys.filter((k) => k.id !== id);
            res.statusCode = 204;
            res.end();
        } else if (req.url === '/api/auth/logout') {
            captured.order.push('logout');
            captured.logoutAuthorization = req.headers.authorization;
            res.end(JSON.stringify({successful: true}));
        } else if (url.pathname === '/idp/auth') {
            const location = `${url.searchParams.get('redirect_uri')}?code=test-oauth-code` +
                `&state=${encodeURIComponent(url.searchParams.get('state'))}&iss=${encodeURIComponent(stubHost)}`;
            res.writeHead(302, {Location: location});
            res.end();
        } else {
            res.statusCode = 404;
            res.end('{}');
        }
    });
    await new Promise((r) => stub.listen(0, '127.0.0.1', r));
    stubHost = `http://127.0.0.1:${stub.address().port}`;

    appProcess = spawn('node', ['app.js'], {
        cwd: path.join(__dirname, '..'),
        env: {...process.env, API_KEY: AUTH_API_KEY, PORT: String(AUTH_PORT), COMPANION_PUBLIC_URL: AUTH_HOST, DEFAULT_IMMICH_HOST: 'https://immich.example.test'},
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    appProcess.stdout.on('data', (d) => processOutput += d);
    appProcess.stderr.on('data', (d) => processOutput += d);
    await waitForAuthServer();
});

after(() => {
    appProcess?.kill();
    stub?.close();
});

test('authorize->IdP->callback happy path; mint+cleanup+logout; session token in no page and no log', async () => {
    resetCaptured();
    const code = await registerDevice('MiBox 4');

    const start = await startOAuth(code);
    assert.equal(start.status, 302);
    assert.match(start.headers.get('location') || '', /\/idp\/auth\?/);

    // Companion called Immich authorize with the documented redirect URI, a
    // device-code-bound state, and a PKCE S256 challenge.
    assert.equal(captured.authorize.redirectUri, REDIRECT_URI);
    assert.ok(captured.authorize.state.startsWith(`${code}.`));
    assert.match(captured.authorize.codeChallenge, /^[A-Za-z0-9_-]{43}$/);

    // Phone browser at the IdP: redirected back to the companion callback.
    const idp = await fetch(start.headers.get('location'), {redirect: 'manual'});
    assert.equal(idp.status, 302);
    const callbackLocation = idp.headers.get('location');
    assert.ok(callbackLocation.startsWith(`${REDIRECT_URI}?code=test-oauth-code&state=${code}.`));

    const page = await (await fetch(callbackLocation)).text();
    assert.match(page, /OAuth sign-in complete/);
    assert.ok(!page.includes(SENTINEL_TOKEN), 'session token leaked into the page');
    assert.ok(!page.includes(SENTINEL_SECRET), 'minted secret leaked into the page');

    // Companion called Immich callback server-to-server with explicit state/verifier.
    assert.equal(captured.callbackCalls, 1);
    assert.equal(captured.callback.state, captured.authorize.state);
    assert.ok(captured.callback.url.startsWith(`${REDIRECT_URI}?`));
    assert.ok(captured.callback.url.includes('code=test-oauth-code'));
    assert.match(captured.callback.codeVerifier, /^[A-Za-z0-9_-]{43,128}$/);

    // Task 5: scoped key minted with the session Bearer, previous companion keys
    // deleted (other apps' keys untouched), session logged out — all before the
    // phone page above was rendered.
    assert.equal(captured.mint.authorization, `Bearer ${SENTINEL_TOKEN}`);
    assert.equal(captured.mint.body.name, `ImmichAndroidTV-MiBox-4-${code}`);
    assert.deepEqual(captured.mint.body.permissions, CANONICAL);
    assert.deepEqual(captured.deleted, ['old-key-1', 'old-key-2']);
    assert.equal(captured.logoutAuthorization, `Bearer ${SENTINEL_TOKEN}`);
    const idx = (n) => captured.order.indexOf(n);
    assert.ok(idx('callback') < idx('mint') && idx('mint') < idx('listKeys') && idx('listKeys') < idx('logout'),
        `unexpected call order: ${captured.order.join(',')}`);

    // TV polling channel: secret + id delivered exactly once.
    const config = await (await fetch(`${AUTH_HOST}/config/${code}`, {
        headers: {'x-api-key': AUTH_API_KEY},
    })).json();
    assert.equal(config.status, 'SUCCESS');
    assert.deepEqual(config.configuration, {host: stubHost, apiKey: SENTINEL_SECRET, keyId: 'mint-1'});
    const again = await (await fetch(`${AUTH_HOST}/config/${code}`, {
        headers: {'x-api-key': AUTH_API_KEY},
    })).json();
    assert.equal(again.status, 'NOT_FOUND');

    await new Promise((r) => setTimeout(r, 200));
    assert.ok(!processOutput.includes(SENTINEL_TOKEN), 'session token leaked into server logs');
    assert.ok(!processOutput.includes(SENTINEL_SECRET), 'minted secret leaked into server logs');
});

test('re-signing-in twice leaves exactly one live companion key (Task 9)', async () => {
    resetCaptured();

    const first = await completeOAuthFlow('MiBox 4');
    assert.match(first.page, /OAuth sign-in complete/);
    const firstConfig = await pollConfig(first.code);
    assert.equal(firstConfig.configuration.keyId, 'mint-1');
    assert.deepEqual(
        stubKeys.filter((k) => k.name.startsWith('ImmichAndroidTV')).map((k) => k.id),
        ['mint-1'],
    );

    const second = await completeOAuthFlow('MiBox 4');
    assert.match(second.page, /OAuth sign-in complete/);
    const secondConfig = await pollConfig(second.code);
    assert.equal(secondConfig.configuration.keyId, 'mint-2');

    const companionKeys = stubKeys.filter((k) => k.name.startsWith('ImmichAndroidTV'));
    assert.equal(companionKeys.length, 1);
    assert.equal(companionKeys[0].id, 'mint-2');
    assert.equal(companionKeys[0].name, `ImmichAndroidTV-MiBox-4-${second.code}`);
    // Other apps' keys are never deleted.
    assert.ok(stubKeys.some((k) => k.id === 'other-app-key'));
});

test('mint failure: actionable error, session still logged out, no partial config', async () => {
    resetCaptured();
    mintFails = true;
    try {
        const code = await registerDevice();
        const start = await startOAuth(code);
        assert.equal(start.status, 302);
        const idp = await fetch(start.headers.get('location'), {redirect: 'manual'});
        const page = await (await fetch(idp.headers.get('location'))).text();

        assert.match(page, /creating the TV API key failed/);
        assert.match(page, /manual API-key entry on the TV/);
        assert.equal(captured.order.includes('listKeys'), false);
        assert.deepEqual(captured.deleted, []);
        assert.ok(captured.order.indexOf('logout') > captured.order.indexOf('mint'),
            `logout must follow failed mint: ${captured.order.join(',')}`);

        const config = await (await fetch(`${AUTH_HOST}/config/${code}`, {
            headers: {'x-api-key': AUTH_API_KEY},
        })).json();
        assert.equal(config.status, 'NO_CONFIG'); // nothing partial stored for the TV
    } finally {
        mintFails = false;
    }
});

test('bad state is rejected before calling Immich callback', async () => {
    const code = await registerDevice();
    const start = await startOAuth(code);
    assert.equal(start.status, 302);

    const callsBefore = captured.callbackCalls;
    const tampered = `${REDIRECT_URI}?code=test-oauth-code&state=${code}.tamperedstate&iss=x`;
    const page = await (await fetch(tampered)).text();
    assert.match(page, /Invalid code!/);
    assert.equal(captured.callbackCalls, callsBefore);
});

test('invalid device code on start renders the error page and never calls authorize', async () => {
    captured.authorize = null;
    const res = await fetch(`${AUTH_HOST}/oauth/start`, {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({code: '000000-x', host: stubHost}),
        redirect: 'manual',
    });
    const page = await res.text();
    assert.match(page, /Invalid code!/);
    assert.equal(captured.authorize, null);
});

test('OAuth disabled on the server surfaces an actionable message', async () => {
    oauthEnabled = false;
    try {
        const code = await registerDevice();
        const res = await startOAuth(code);
        const page = await res.text();
        assert.match(page, /OAuth is not enabled on this server/);
        assert.match(page, /manual API-key entry on the TV/);
    } finally {
        oauthEnabled = true;
    }
});

test('GET /oauth renders the entry page with nav to the other methods', async () => {
    const page = await (await fetch(`${AUTH_HOST}/oauth?code=123456`)).text();
    assert.match(page, /Login with API key/);
    assert.match(page, /Login with username/);
    assert.match(page, /action="\/oauth\/start"/);
    assert.match(page, /value="123456"/);
});

test('root URL (the TV QR link) redirects to OAuth; API-key page lives at /api-key', async () => {
    const root = await fetch(`${AUTH_HOST}/?code=777777`, {redirect: 'manual'});
    assert.equal(root.status, 302);
    assert.equal(root.headers.get('location'), '/oauth?code=777777');

    const page = await (await fetch(`${AUTH_HOST}/api-key?code=777777`)).text();
    assert.match(page, /action="\/api-key"/);
    assert.match(page, /value="777777"/);

    // The API-key form still registers a device config end-to-end via /api-key.
    const reg = await (await fetch(`${AUTH_HOST}/register-device`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'x-api-key': AUTH_API_KEY},
        body: JSON.stringify({deviceModel: 'TestTV'}),
    })).json();
    const done = await (await fetch(`${AUTH_HOST}/api-key`, {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({code: reg.code, apiKey: 'manual-key', host: 'https://immich.example.test'}),
    })).text();
    assert.match(done, /Registered your device!/);
    const config = await (await fetch(`${AUTH_HOST}/config/${reg.code}`, {
        headers: {'x-api-key': AUTH_API_KEY},
    })).json();
    assert.deepEqual(config.configuration, {apiKey: 'manual-key', host: 'https://immich.example.test'});
});

test('all three login pages carry the same (valid) Bootstrap SRI hash', () => {
    // A truncated/wrong integrity hash makes browsers refuse the CSS, leaving
    // that tab unstyled while the others look fine (regression: login-oauth).
    const fs = require('node:fs');
    const viewsDir = path.join(__dirname, '..', 'views');
    const hashes = ['login.hbs', 'login-username.hbs', 'login-oauth.hbs'].map((f) => {
        const m = fs.readFileSync(path.join(viewsDir, f), 'utf8').match(/integrity="sha384-([^"]+)"/);
        assert.ok(m, `${f} is missing the Bootstrap integrity hash`);
        return m[1];
    });
    assert.equal(new Set(hashes).size, 1, `Bootstrap integrity hashes differ: ${hashes.join(' vs ')}`);
});

test('DEFAULT_IMMICH_HOST prefills the host field and an explicit host wins', async () => {
    const page = await (await fetch(`${AUTH_HOST}/oauth?code=123456`)).text();
    assert.match(page, /name="host" value="https:\/\/immich\.example\.test"|value="https:\/\/immich\.example\.test"[^>]*name="host"/);
    const explicit = await (await fetch(`${AUTH_HOST}/oauth?code=123456&host=https://other.example.test`)).text();
    assert.match(explicit, /value="https:\/\/other\.example\.test"/);
    assert.doesNotMatch(explicit, /value="https:\/\/immich\.example\.test"/);
});
