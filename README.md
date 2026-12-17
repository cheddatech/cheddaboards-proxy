# CheddaBoards Proxy

The REST API in front of the [CheddaBoards canister](https://github.com/cheddatech/cheddaboards). It is the code behind `api.cheddaboards.com`.

Games talk plain HTTPS to this proxy. The proxy checks the game's API key or the player's Google / Apple sign-in, then calls the canister with its own signing identity, the **verifier**. The canister only accepts privileged calls (minting sessions, writing scores for API-key players) from that identity, and it stores everything and enforces the rules.

**This is a transitional layer.** Logic is moving into the canister over time: board reads already bypass the proxy, and device-code state and API-key submits are next. The aim is for this to shrink to a small token verifier.

## What it does

- **Auth:** Google and Apple ID-token verification against the providers' published keys, anonymous device sessions, and the device-code flow ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)) for linking a game client to an account via a code or QR.
- **Scores and achievements:** API-key and session submits, batch achievement unlocks, play-session time validation, and fan-out board conversion.
- **Display names:** a second, optional name per account in any script, validated and normalised here. Board rows carry `displayName` when the player has set one.
- **Cloud saves (optional):** per-player game saves for linked accounts, kept in a separate saves canister. Off unless you set `SAVES_CANISTER_ID`. See [Cloud saves](#cloud-saves).
- **Abuse limits:** tier limits per API key, per-player and per-IP submit caps, a 2-second write guard, limits on sign-in and other unauthenticated routes, and a pause list per game.
- **Reads:** scoreboards, archives and ranks, with short CDN-friendly caching.
- **Dev dashboard routes:** scoreboard management, moderation and display-name settings. Ownership is checked by the canister. Per-game OAuth credentials are retired: those routes answer 410.

`GET /docs` on a running instance lists every route.

## Running it

Node 20 or later. The files:

- `api.js`, all route logic, exported as a Netlify-style `handler(event)`.
- `server.js`, a plain Node HTTP adapter around that handler. It caps request bodies at 64 KB (`MAX_BODY_BYTES`).
- `saves.js`, the cloud saves routes. Loaded always, active only when `SAVES_CANISTER_ID` is set.
- `memstore.js`, the in-memory key/value store used for device codes.
- `_lib/cheddaboards_v2_backend.did.js`, the canister's Candid bindings. Generate it from the canister repo with `dfx generate`, and regenerate it whenever the canister interface changes.
- `_lib/cheddaboards_saves.did.js`, the saves canister's Candid bindings.

```
npm ci
CANISTER_ID=... VERIFIER_IDENTITY='...' npm start   # listens on $PORT, default 8080
```

On Cloud Run, `gcloud run deploy <service> --source . --max-instances 1` builds it with buildpacks. No Dockerfile is needed.

> **Single instance only.** Every limiter, cache and the device-code store live in process memory. Run with max-instances = 1 (on Cloud Run: `--max-instances 1`). A second instance halves every limit and breaks device-code login.

Check a deploy with `GET /health`. It reports the version and build stamp, the principal the proxy signs as (this must match the canister's verifier), whether cloud saves are on, and the caller's forwarding chain.

## Environment variables

### Required

| Variable | Purpose |
|---|---|
| `CANISTER_ID` | Your CheddaBoards canister |
| `VERIFIER_IDENTITY` | Serialized Ed25519 identity JSON the proxy signs with. Its principal must be the canister's verifier. Never commit it. |

### Optional

| Variable | Default | Purpose |
|---|---|---|
| `ICP_HOST` | `https://icp-api.io` | IC gateway |
| `SAVES_CANISTER_ID` | none | Your cloud saves canister. Unset = the `/saves` routes are off. |
| `GOOGLE_CLIENT_IDS` | none | Comma-separated Google client IDs accepted for sign-in. Only these are accepted; games cannot register their own. |
| `APPLE_BUNDLE_ID` | none | Apple bundle/service ID accepted for sign-in |
| `DEVICE_AUTH_GOOGLE_CLIENT_ID` | none | Client ID used by your `/link` verification page |
| `DEVICE_AUTH_APPLE_BUNDLE_ID` | none | Bundle/service ID used by your `/link` page |
| `DEVICE_AUTH_URL` | `https://cheddaboards.com/link` | Verification page shown to players |
| `CLIENT_IP_HOPS` | `0` (leftmost entry) | Where the real client sits in `X-Forwarded-For`, counted from the right. See below. |
| `PAUSED_GAMES` | none | Comma-separated game IDs whose submits get a 503 |
| `SUBMIT_CAP_IP_PER_MIN` | `60` | Score submits per client IP per minute |
| `SUBMIT_CAP_PLAYER_PER_HOUR` | `500` | Submits per (game, player) per hour |
| `LIMIT_ANON_AUTH_PER_IP_HOUR` | `120` | Anonymous sign-ins per IP |
| `LIMIT_SOCIAL_AUTH_PER_IP_HOUR` | `30` | Google / Apple sign-ins per IP |
| `LIMIT_SOCIAL_AUTH_PER_ACCOUNT_HOUR` | `20` | Google / Apple sign-ins per provider account |
| `LIMIT_DEVICE_CODE_PER_IP_HOUR` | `30` | Device codes requested per IP |
| `LIMIT_DEVICE_APPROVE_PER_IP_HOUR` | `30` | Device-code approvals per IP |
| `LIMIT_DEVICE_STATUS_PER_IP_MIN` | `60` | Device-code status checks per IP |
| `LIMIT_SESSION_PLAY_PER_SESSION_HOUR` | `240` | Play-session start/end calls per signed-in session |
| `LIMIT_ACHIEVEMENT_CALLS_PER_PLAYER_HOUR` | `120` | Achievement unlock calls per player |
| `MAX_ACHIEVEMENTS_PER_REQUEST` | `100` | Batch size cap |
| `LIMIT_DISPLAY_NAME_PER_PLAYER_HOUR` | `20` | Display-name changes per player |
| `NICK_NOOP_TTL_MS` | `1800000` (30 min) | How long an unchanged nickname is answered from memory, with no canister write |
| `REJECT_LOG_EVERY` | `25` | During a burst of rate-limit rejects, log the first and then every Nth |
| `GOOGLE_CLOUD_PROJECT` | `cheddaboards-proxy` | Project ID used to link log lines to their request trace in Cloud Logging. Set it to your own. |
| `DEVICE_CODE_MAX_PENDING` | `5000` | Pending device codes held at once |
| `RESEND_API_KEY` | none | Enables `/request-upgrade` emails (via [Resend](https://resend.com)) |
| `UPGRADE_EMAIL_TO` | none | Where upgrade requests go. Required if `RESEND_API_KEY` is set. |
| `UPGRADE_EMAIL_FROM` | Resend sandbox sender | Sender address |
| `UPGRADE_REQUIRE_SESSION` | off | `1` = only accept upgrade requests carrying a dashboard session |
| `LIMIT_UPGRADE_REQ_PER_IP_HOUR` | `5` | Upgrade requests per IP |

### Setting `CLIENT_IP_HOPS`

Callers control the left of `X-Forwarded-For`; each proxy in front of you appends to the right. Set this before relying on the per-IP limits.

1. Deploy, then run:

   ```
   curl -H "X-Forwarded-For: 1.2.3.4" https://<your-host>/health
   ```

2. In `clientIp.chain`, find your real IP and count its position from the right, where the last entry is 1. Set that number.
3. Run the curl again: `resolved` should be your IP.

If you set the number too low, every player behind your CDN shares one IP and gets throttled together. If you set it too high, callers can choose their own IP.

Behind Firebase Hosting the answer is 2. Hitting Cloud Run directly skips the CDN, so restrict direct access if the per-IP limits matter to you.

## Cloud saves

Optional. Set `SAVES_CANISTER_ID` to a deployed saves canister and the `/saves` routes switch on; `GET /health` then reports `"cloudSaves": true`. Leave it unset and they stay off.

- Saves are for players with a linked account (Google or Apple sign-in). Guests keep saving on their own device.
- The saves canister only accepts calls from this proxy, so its verifier must be the same principal `GET /health` reports under `signingPrincipal`.
- Limits (slots, size, how often a save can be written) are set per game in the saves canister.
- A game with no settings yet is switched on with default limits the first time it makes a cloud save call, if its developer's account has cloud saves. Set `SAVES_AUTO_ENABLE=0` to turn that off.

| Variable | Default | Purpose |
|---|---|---|
| `SAVES_AUTO_ENABLE` | on | `0` = never switch a game on automatically |
| `SAVES_DEFAULT_SLOTS` | `3` | Save slots per player for a game switched on automatically (1 to 8) |
| `SAVES_DEFAULT_MAX_BYTES` | `32768` | Largest save, in bytes |
| `SAVES_DEFAULT_GAP_SECS` | `10` | Minimum seconds between writes by one player |
| `SAVES_DEFAULT_PUBLIC` | on | `0` = public (shareable) saves off by default |

The routes live in `saves.js`.

## Status codes and logs

Errors come back as `{ "ok": false, "error": "..." }`. The ones worth handling in a client:

| Status | Meaning |
|---|---|
| `400` | The request was refused: a validation rule, the 2-second write guard, or a canister rule such as a score cap. The `error` text says which. |
| `401` | Bad or revoked API key, or a dead session. Sign in again. |
| `429` | A rate limit. `Retry-After` says how many seconds to wait. |
| `503` | The canister could not be reached (a subnet upgrade, a canister stopped for a deploy, a network blip), or the game is paused. `Retry-After` is set. Safe to retry reads; a submit may be retried after the wait. |
| `500` | A fault in the proxy itself. |

Every log line is one JSON object on stdout or stderr, which Cloud Logging parses into `jsonPayload`. Lines carry an `evt` field to filter on:

- `request`: one per request, written when it finishes, with `method`, `path`, `status`, `ms` and `game` when known.
- `submit`: one per score submit, with `game`, `board`, `auth` and `result` (`ok` or `err`, plus the reason in `err`).
- `guard_reject`, `submit_cap_reject`, `route_limit_reject`, `key_reject`: a request turned away, with the reason.
- `board_read_err`, `submit_err`, `profile_err` and similar: a canister call that failed, with the IC's reason in `detail`.

Player IDs, device IDs and session tokens are never logged raw. Logs carry a short fingerprint in their place.

## Security

Report vulnerabilities as described in the canister repo's [SECURITY.md](https://github.com/cheddatech/cheddaboards/blob/main/SECURITY.md). Only the latest release is supported.

Game API keys ship inside game clients, so treat them as public. They identify a game, not a trusted caller. Leaderboard integrity comes from play-session validation, the submit caps and dev moderation, not from keeping keys secret.

## License

MIT, © CheddaTech Ltd. See [LICENSE](LICENSE).
