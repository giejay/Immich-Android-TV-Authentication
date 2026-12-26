# Immich Android TV — companion auth server

Phone-facing sign-in companion for the Immich Android TV app. The TV shows a QR
code linking here; the phone completes sign-in and this server hands the resulting
host + API key back to the TV via the polling `GET /config/:code` endpoint.

Sign-in methods:

- **OAuth** (`/oauth`) — preferred. The companion calls Immich's
  `POST /api/oauth/authorize` and `POST /api/oauth/callback` server-to-server
  (caller-supplied `state` + PKCE, no cookies); the phone browser only visits the
  user's identity provider. The Immich session token obtained at callback is used
  request-locally to mint a scoped API key (`ImmichAndroidTV-<model>-<deviceCode>`, canonical
  permission list), previously minted companion keys for the account are deleted,
  and the session is logged out before the phone page responds — the token is never
  persisted or logged. The user's password is never entered on this server.
- **Username/password** (`/username`) — fallback for servers without OAuth.
  The password is sent to the user's own Immich server and exchanged there for a
  scoped API key (canonical permission list: `TV_API_KEY_PERMISSIONS` in `app.js`).
- **API key** (`/api-key`) — paste an existing key.

## Admin setup for OAuth

1. Enable OAuth in Immich (Administration → Settings → OAuth) against your IdP.
2. Register this server's OAuth callback as a redirect URI on the IdP client
   used by Immich:

   ```
   https://<public-host-of-this-server>/oauth/callback
   ```

   This is a single fixed URI — it does not vary per device or per Immich server.
3. If this server runs behind a proxy/TLS terminator that does not forward the
   public scheme and host, set the environment variable
   `COMPANION_PUBLIC_URL=https://<public-host>` so the redirect URI sent to
   Immich/the IdP is correct.

Device codes (`POST /register-device`) and pending OAuth flows expire after
180 seconds; starting an OAuth flow refreshes the device code's window once.
If a code expires mid-flow the phone page shows an error and sign-in must be
restarted on the TV.

## Deployment

Build and run the committed `Dockerfile`, exposing port 5000 (directly or
behind a reverse proxy). Configuration comes from environment variables (see
`.env.example`); set `API_KEY` to a long random secret.

When the proxy mounts this server under a path prefix (e.g.
`handle_path /immich-tv-auth/*`, which strips the prefix), set
`COMPANION_PUBLIC_URL=https://<public-host>/immich-tv-auth` in `.env`: rendered
links/forms then carry the prefix and the OAuth redirect URI becomes
`https://<public-host>/immich-tv-auth/oauth/callback`. Optionally set
`DEFAULT_IMMICH_HOST` to prefill the Host field on all phone sign-in pages
(used when submitted empty) for single-server deployments.

The TV app must be built with `authentication_url` pointing at this server's
public URL (with trailing slash) and `api_key` equal to this server's
`API_KEY` (both in the gitignored
`app/src/main/res/values/strings-other.xml`).
