const path = require("path");
const ExpiryMap = require('expiry-map');
const crypto = require('crypto');
const http = require('http');
const express = require('express');
const app = require('@root/async-router').Router();

const publicDir = path.join(__dirname, './public')

app.use(express.static(publicDir))
app.use(express.urlencoded({extended: 'false'}))
app.use(express.json())

// When deployed under a path prefix (e.g. https://host/immich-tv-auth/ behind a
// reverse proxy that strips the prefix), rendered links/forms must carry the
// prefix. COMPANION_PUBLIC_URL is the single source of truth for it; empty (the
// default root deployment) leaves every URL unchanged.
function companionBasePath() {
    const publicUrl = (process.env.COMPANION_PUBLIC_URL || '').trim();
    if (!publicUrl) return '';
    try {
        return new URL(publicUrl).pathname.replace(/\/+$/, '');
    } catch {
        return '';
    }
}
const BASE_PATH = companionBasePath();

// Optional single-server deployments: DEFAULT_IMMICH_HOST
// prefills the Host field on every sign-in page and is used when the field is
// submitted empty, so phone users don't have to type their server's URL.
// Unset (the multi-server default) leaves the field empty as before.
const DEFAULT_HOST = (process.env.DEFAULT_IMMICH_HOST || '').trim().replace(/\/+$/, '');

function hostOrDefault(host) {
    const cleaned = String(host || '').trim().replace(/\/+$/, '');
    return cleaned || DEFAULT_HOST;
}

// `{{hostValue host}}` in the templates: the submitted/echoed host when there
// is one, otherwise the configured default (via res.locals).
require('hbs').registerHelper('hostValue', function (host) {
    return hostOrDefault(host || this?.host) || this?.defaultHost || '';
});

app.use((req, res, next) => {
    res.locals.basePath = BASE_PATH;
    res.locals.defaultHost = DEFAULT_HOST;
    if (req.query && req.query.host) {
        res.locals.host = String(req.query.host);
    }
    next();
});

const deviceCodes = new ExpiryMap(180000, []);

// OAuth (Task 4): pending authorize flows, held in memory only.
// oauthPending: deviceCode -> {host, state, codeVerifier, redirectUri} (never logged).
// The session token from callback is used request-locally in the callback handler
// (mint -> delete old keys -> logout) and never stored anywhere (Task 5).
const oauthPending = new ExpiryMap(180000, []);

// Device model reported by the TV at register-device time, used only to name-key
// minted API keys. Kept separate from deviceCodes: that map's {}-means-pending
// shape is load-bearing for GET /config.
const deviceModels = new ExpiryMap(180000, []);

function sanitizeDeviceModel(model) {
    const cleaned = String(model || '')
        .replace(/[^A-Za-z0-9-]+/g, '-')
        .replace(/-{2,}/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40);
    return cleaned || 'TV';
}

// ImmichAndroidTV-<model>-<deviceCode>: unique per device/sign-in and identifiable
// in the Immich web UI. Old keys from any companion flow share the ImmichAndroidTV
// prefix, which is what delete-previous-key cleanup matches on.
function tvApiKeyName(deviceCode) {
    return `ImmichAndroidTV-${sanitizeDeviceModel(deviceModels.get(deviceCode))}-${deviceCode}`;
}

// Canonical scoped permissions for keys minted for the TV app — frozen in Task 1 of
// Immich-Android-TV docs/architecture/oauth-scoped-pat/permission-audit.md (do not edit
// here without updating that audit). asset.update is required for the favorite toggle.
const TV_API_KEY_PERMISSIONS = Object.freeze([
    "album.read", "asset.download", "asset.read", "asset.update", "asset.view",
    "folder.read", "map.read", "memory.read", "partner.read", "person.read", "person.statistics"
]);

// OAuth is the default sign-in method: the TV's QR code points at the root
// URL, so land there. The API-key page keeps its own /api-key route (linked
// from the nav on every page) so this redirect doesn't make it unreachable.
app.get("/", (req, res) => {
    const params = new URLSearchParams();
    if (req.query.code) params.set('code', String(req.query.code));
    if (req.query.host) params.set('host', String(req.query.host));
    const query = params.toString();
    res.redirect(`${BASE_PATH}/oauth${query ? `?${query}` : ''}`);
})

app.get("/api-key", (req, res) => {
    res.render("login", {
        code: req.query.code
    })
})

app.get("/username", (req, res) => {
    res.render("login-username", {
        code: req.query.code
    })
})

app.post("/username", async (req, res) => {
    const {code, email, password, host: submittedHost} = req.body;
    const host = hostOrDefault(submittedHost);
    if (!deviceCodes.get(code)) {
        res.render("login-username", {
            message: "Invalid code!",
            email, password, host
        });
    } else {
        const url = `${host}/api/auth/login`;
        const body = JSON.stringify({
            email,
            password
        });
        let loginResponse;
        try {
            loginResponse = await (await fetch(url, {
                method: 'POST',
                body: body,
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                }
            })).json();
        } catch (e) {
            console.error(e);
            res.render("login-username", {
                message: "Invalid hostname!",
                email, password, host, code
            });
            return;
        }
        if (loginResponse.accessToken) {
            let apiKeyResponse;
            try {
                apiKeyResponse = await (await fetch(`${host}/api/api-keys`, {
                    method: 'POST',
                    body: JSON.stringify({
                        name: tvApiKeyName(code),
                        permissions: TV_API_KEY_PERMISSIONS
                    }),
                    headers: {
                        'Content-Type': 'application/json',
                        'Accept': 'application/json',
                        'Cookie': `immich_access_token=${loginResponse.accessToken}`
                    }
                })).json();
            } catch (e) {
                console.error(e);
                res.render("login-username", {
                    message: "Error occurred while creating API key, please contact developer.",
                    email, password, host, code
                });
                return;
            }

            deviceCodes.set(code, {apiKey: apiKeyResponse.secret, host});
            res.render("login-username", {
                message: `Success! Created API key with name: ${apiKeyResponse.apiKey.name} and will use that in the TV app.`,
                host, email, password, code
            })
        } else {
            res.render("login-username", {
                message: "Invalid username/password!",
                host, email, password, code
            });
        }
    }
})

// --- OAuth-by-phone (Tasks 4/5) -------------------------------------------------
// Companion calls Immich authorize/callback server-to-server with caller-supplied
// state/PKCE in the DTOs (no cookies); the phone browser only visits the IdP.
// The redirect URI below is the single https companion callback an admin registers
// at their IdP. Set COMPANION_PUBLIC_URL (e.g. https://auth.example.com) when this
// server sits behind a proxy that does not pass the public scheme/host through.

function getOAuthRedirectUri(req) {
    const publicUrl = (process.env.COMPANION_PUBLIC_URL || '').replace(/\/+$/, '');
    if (publicUrl) {
        return `${publicUrl}/oauth/callback`;
    }
    const proto = (req.get('x-forwarded-proto') || req.protocol || 'https').split(',')[0].trim();
    return `${proto}://${req.get('host')}/oauth/callback`;
}

function renderOAuth(req, res, message, host, code) {
    res.render("login-oauth", {message, host, code});
}

// Task 5 helpers. None of these log tokens/secrets. All authenticate with the
// transient OAuth session token as a Bearer header (spike-proven).
async function mintTvApiKey(host, accessToken, deviceCode) {
    const response = await fetch(`${host}/api/api-keys`, {
        method: 'POST',
        body: JSON.stringify({
            name: tvApiKeyName(deviceCode),
            permissions: TV_API_KEY_PERMISSIONS
        }),
        headers: {'Content-Type': 'application/json', 'Accept': 'application/json', 'Authorization': `Bearer ${accessToken}`}
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || !body.secret) {
        return null;
    }
    // v3.0.0 nests the id under apiKey; newer servers also return it flat.
    return {secret: body.secret, id: body.id ?? body.apiKey?.id};
}

// Best-effort: delete keys previously minted by this companion for this account
// (name prefix ImmichAndroidTV, incl. the password flow's fixed-name keys), so
// re-sign-in leaves no orphaned keys. Never touches other apps' keys, and runs
// only after a successful mint. Failures are swallowed: the new key already works.
async function deletePreviousTvApiKeys(host, accessToken, newKeyId) {
    const response = await fetch(`${host}/api/api-keys`, {
        headers: {'Accept': 'application/json', 'Authorization': `Bearer ${accessToken}`}
    });
    if (!response.ok) {
        return;
    }
    const keys = await response.json().catch(() => []);
    for (const key of keys || []) {
        if (key.name?.startsWith('ImmichAndroidTV') && key.id !== newKeyId) {
            await fetch(`${host}/api/api-keys/${key.id}`, {
                method: 'DELETE',
                headers: {'Authorization': `Bearer ${accessToken}`}
            }).catch(() => {});
        }
    }
}

async function logoutSession(host, accessToken) {
    await fetch(`${host}/api/auth/logout`, {
        method: 'POST',
        body: JSON.stringify({}),
        headers: {'Content-Type': 'application/json', 'Authorization': `Bearer ${accessToken}`}
    }).catch(() => {});
}

app.get("/oauth", (req, res) => {
    res.render("login-oauth", {
        code: req.query.code
    })
})

app.post("/oauth/start", async (req, res) => {
    const code = req.body.code;
    const host = hostOrDefault(req.body.host);
    if (!deviceCodes.get(code)) {
        renderOAuth(req, res, "Invalid code! The code shown on the TV may have expired; restart sign-in on the TV.", host, code);
        return;
    }
    if (!host) {
        renderOAuth(req, res, "Please enter the Immich server host (e.g. https://immich.example.com).", host, code);
        return;
    }

    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
    // Bind the pending flow to the device code via the state value: the IdP redirect
    // URI must stay a fixed registered string, so the code cannot ride in the URL.
    const state = `${code}.${crypto.randomBytes(16).toString('base64url')}`;
    const redirectUri = getOAuthRedirectUri(req);

    let authorizeResponse;
    try {
        const response = await fetch(`${host}/api/oauth/authorize`, {
            method: 'POST',
            body: JSON.stringify({redirectUri, state, codeChallenge}),
            headers: {'Content-Type': 'application/json', 'Accept': 'application/json'}
        });
        authorizeResponse = await response.json().catch(() => ({}));
        if (!response.ok || !authorizeResponse.url) {
            if (authorizeResponse.message === 'OAuth is not enabled') {
                renderOAuth(req, res, "OAuth is not enabled on this server. Ask the admin to enable OAuth in Immich, or use manual API-key entry on the TV.", host, code);
            } else {
                renderOAuth(req, res, "Could not start OAuth on this server. Check the host, or use manual API-key entry on the TV.", host, code);
            }
            return;
        }
    } catch (e) {
        renderOAuth(req, res, "Invalid hostname!", host, code);
        return;
    }

    oauthPending.set(code, {host, state, codeVerifier, redirectUri});
    // Refresh the device code: the TV only polls for ~180s, and the IdP round-trip
    // (possibly with MFA) starts now, not when the QR was generated.
    deviceCodes.set(code, {});
    res.redirect(authorizeResponse.url);
})

app.get("/oauth/callback", async (req, res) => {
    const fail = (message) => {
        const deviceCode = (req.query.state || '').split('.')[0];
        const host = deviceCode ? oauthPending.get(deviceCode)?.host : undefined;
        if (deviceCode) {
            oauthPending.delete(deviceCode);
        }
        renderOAuth(req, res, message, host, deviceCode || req.query.code);
    };

    if (req.query.error) {
        fail(`OAuth failed: ${req.query.error}`);
        return;
    }

    const state = req.query.state || '';
    const deviceCode = state.split('.')[0];
    const pending = oauthPending.get(deviceCode);
    // Bad/missing state, or the TV's device code expired while the user was at the IdP:
    // reject before calling Immich, store nothing.
    if (!pending || pending.state !== state || !deviceCodes.get(deviceCode)) {
        fail("Invalid code! The code shown on the TV may have expired; restart sign-in on the TV.");
        return;
    }

    let loginResponse;
    try {
        const response = await fetch(`${pending.host}/api/oauth/callback`, {
            method: 'POST',
            body: JSON.stringify({
                url: `${pending.redirectUri}?${new URLSearchParams(req.query).toString()}`,
                state: pending.state,
                codeVerifier: pending.codeVerifier
            }),
            headers: {'Content-Type': 'application/json', 'Accept': 'application/json'}
        });
        loginResponse = await response.json().catch(() => ({}));
        if (!response.ok || !loginResponse.accessToken) {
            fail("OAuth failed while signing in to this server. Please try again, or use manual API-key entry on the TV.");
            return;
        }
    } catch (e) {
        fail("Could not reach this server to finish sign-in. Please try again.");
        return;
    }

    oauthPending.delete(deviceCode);

    // Task 5: mint the scoped key, clean up previous companion-minted keys, then
    // log the session out — all before responding to the phone. The session token
    // stays request-local: never rendered, persisted, or logged. On mint failure
    // nothing is stored in deviceCodes (no partial config for the TV to poll).
    const accessToken = loginResponse.accessToken;
    let minted = null;
    try {
        minted = await mintTvApiKey(pending.host, accessToken, deviceCode);
    } catch (e) {
        minted = null;
    }
    if (minted) {
        await deletePreviousTvApiKeys(pending.host, accessToken, minted.id).catch(() => {});
        deviceCodes.set(deviceCode, {host: pending.host, apiKey: minted.secret, keyId: minted.id});
    }
    await logoutSession(pending.host, accessToken);

    if (!minted) {
        renderOAuth(req, res, "Sign-in completed, but creating the TV API key failed. Please try again, or use manual API-key entry on the TV.", pending.host, deviceCode);
        return;
    }
    renderOAuth(req, res, "OAuth sign-in complete. You can return to the TV app.", pending.host, deviceCode);
})

app.post("/register-device", (req, res) => {
    checkAuth(req, res, (res) => {
        const code = getDeviceCode();
        if (req.body?.deviceModel) {
            deviceModels.set(code, req.body.deviceModel);
        }
        res.send({code})
    })
});

function handleApiKeyLogin(req, res) {
    const {code, apiKey, host: submittedHost} = req.body;
    const host = hostOrDefault(submittedHost);
    if (!deviceCodes.get(code)) {
        res.render("login", {
            message: "Invalid code!",
            code, apiKey, host
        });
    } else {
        deviceCodes.set(code, {apiKey, host});
        res.render("login", {
            message: "Registered your device!",
            code, apiKey, host
        });
    }
}

// POST / kept for pages rendered before the /api-key route existed.
app.post('/', handleApiKeyLogin);
app.post("/api-key", handleApiKeyLogin);

app.get("/config/:deviceCode", (req, res) => {
    const deviceCode = req.params.deviceCode;
    checkAuth(req, res, (res) => {
        const configuration = deviceCodes.get(deviceCode);
        if (!configuration) {
            res.send({
                status: 'NOT_FOUND'
            })
        } else if (!Object.keys(configuration).length) {
            res.send({
                status: 'NO_CONFIG'
            })
        } else {
            deviceCodes.delete(deviceCode);
            res.send({
                status: 'SUCCESS',
                configuration
            })
        }
    })
});

function getDeviceCode() {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    if (!deviceCodes.get(code)) {
        deviceCodes.set(code, {});
        return code
    } else {
        return getDeviceCode();
    }
}

function checkAuth(req, res, callback) {
    if (process.env.API_KEY !== req.get('x-api-key')) {
        res.send(403, 'Invalid API Key')
    } else {
        callback(res)
    }
}

// Start node.js express server
const server = express().use('/', app).set('view engine', 'hbs');
http.createServer(server).listen(process.env.PORT || 5000, function () {
    console.info('Listening on', this.address());
});
