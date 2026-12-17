// saves.js — cloud saves routes (proxy v1.13.0, saves canister v0.2.0).
//
// Per-player game saves live in their own canister (SAVES_CANISTER_ID). This
// module authenticates the player with the main canister, works out a private
// player key, and forwards to the saves canister signed as the verifier.
//
// Cloud saves are for LINKED accounts only (Google / Apple sign-in). A guest's
// save already lives on their device, so API-key and anonymous-session callers
// get a 403 that says so.
//
//   GET    /saves                 own slots (no data) + this game's limits
//   GET    /saves/:slot           own save: data (base64) + meta
//   PUT    /saves/:slot           { data, expectedVersion, summary?, public? }
//   DELETE /saves/:slot
//   GET    /games/:gameId/saves/public/:nickname/:slot    no auth
//
// All /saves routes need X-Session-Token and X-Game-ID.
//
// A game has cloud saves only after its config is set on the saves canister
// (setGameConfig: enabled, slots, size, write gap, public allowed).
//
// Early access (v1.15.0): cloud saves switch themselves on for the games of
// a developer whose account has them. The first time a game with NO config
// makes a cloud save call, this asks the main canister for the owner's tier
// (getGameTier, canister v0.19.2) and, if the account has cloud saves, writes
// the default config below. A game whose config exists is never touched, so
// switching a game off by hand (enabled = false) sticks. Every other game
// gets the usual "not enabled" answer.
// Limits: SAVES_DEFAULT_SLOTS, SAVES_DEFAULT_MAX_BYTES, SAVES_DEFAULT_GAP_SECS,
// SAVES_DEFAULT_PUBLIC (1/0). SAVES_AUTO_ENABLE=0 turns the whole thing off.
// (The older SAVES_PRO_* names are still read, so existing setups keep working.)

import { Actor, HttpAgent } from "@dfinity/agent";
import crypto from "crypto";
import { idlFactory as savesIdl } from "./_lib/cheddaboards_saves.did.js";

const SLOT_RE = /^[0-7]$/;
const GAME_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const NAME_RE = /^[A-Za-z0-9_]{1,64}$/;
const SUMMARY_MAX_CHARS = 80;

const ACTOR_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 5 * 60 * 1000; // how long a validated session is trusted here
const CONFIG_TTL_MS = 60 * 1000;
const MAX_SESSIONS = 5000;
const MAX_CONFIGS = 2000;
const MAX_GAPS = 20000;

// First of the given env vars that is set. Each setting has a current name
// and an older one that is still honoured.
function envFirst(...names) {
  for (const name of names) {
    const v = process.env[name];
    if (v !== undefined && v !== "") return v;
  }
  return undefined;
}
function envNum(names, fallback, min, max) {
  const n = Number(envFirst(...names));
  return Number.isFinite(n) && n >= min && n <= max ? Math.floor(n) : fallback;
}
const AUTO_ENABLE = envFirst("SAVES_AUTO_ENABLE", "SAVES_PRO_AUTO") !== "0";
// The tier value the main canister reports for an account that has cloud saves.
const CLOUD_SAVES_TIER = "pro";
// Keep in step with CLOUD_SAVE_DEFAULTS in the developer dashboard.
const DEFAULT_LIMITS = {
  maxSlots: envNum(["SAVES_DEFAULT_SLOTS", "SAVES_PRO_SLOTS"], 3, 1, 8),
  maxBytes: envNum(["SAVES_DEFAULT_MAX_BYTES", "SAVES_PRO_MAX_BYTES"], 32768, 1024, 1048576),
  minWriteGapSecs: envNum(["SAVES_DEFAULT_GAP_SECS", "SAVES_PRO_GAP_SECS"], 10, 0, 3600),
  allowPublic: envFirst("SAVES_DEFAULT_PUBLIC", "SAVES_PRO_PUBLIC") !== "0",
};
// Just the one main-canister query this module needs, declared here so the
// generated bindings in _lib don't have to be rebuilt for it.
const tierIdl = ({ IDL }) => IDL.Service({ getGameTier: IDL.Func([IDL.Text], [IDL.Text], ["query"]) });

const LINKED_ONLY =
  "Cloud saves need a linked account (sign in with Google or Apple). Guest progress stays on this device.";

export function createSaves({
  canisterId, // SAVES_CANISTER_ID; empty switches the feature off
  mainCanisterId, // main CheddaBoards canister, for getGameTier (optional)
  host,
  getIdentity, // () => verifier identity
  respond, error, success, // api.js response helpers
  logJson, logError, fp, boundedSet,
  createAgent, // optional override, for tests against a local replica
}) {
  const enabled = !!canisterId;
  let actor = null;
  let actorAt = 0;

  const sessions = new Map(); // session token -> { at, playerKey, nickname, linked }
  const configs = new Map(); // gameId -> { at, cfg | null }
  const lastWrite = new Map(); // "gameId:playerKey" -> ms of last accepted write

  async function getSavesActor() {
    const now = Date.now();
    if (!actor || now - actorAt > ACTOR_TTL_MS) {
      const agent = createAgent
        ? await createAgent()
        : new HttpAgent({ host, identity: getIdentity() });
      actor = Actor.createActor(savesIdl, { agent, canisterId });
      actorAt = now;
    }
    return actor;
  }

  let tierActor = null;
  let tierActorAt = 0;
  async function getTierActor() {
    const now = Date.now();
    if (!tierActor || now - tierActorAt > ACTOR_TTL_MS) {
      const agent = createAgent
        ? await createAgent()
        : new HttpAgent({ host, identity: getIdentity() });
      tierActor = Actor.createActor(tierIdl, { agent, canisterId: mainCanisterId });
      tierActorAt = now;
    }
    return tierActor;
  }

  // Early access default: a game with no config at all gets the default one
  // if its owner's account has cloud saves. Returns the new raw config, or
  // null (no cloud saves, unknown, switched off or any error: the caller then
  // answers "not enabled" as before).
  async function autoEnableIfAllowed(gameId) {
    if (!AUTO_ENABLE || !mainCanisterId) return null;
    try {
      const tier = await (await getTierActor()).getGameTier(gameId);
      if (tier !== CLOUD_SAVES_TIER) return null;
      const raw = await (await getSavesActor()).setGameConfig(gameId, {
        enabled: true,
        readOnly: false,
        maxSlots: BigInt(DEFAULT_LIMITS.maxSlots),
        maxBytes: BigInt(DEFAULT_LIMITS.maxBytes),
        minWriteGapSecs: BigInt(DEFAULT_LIMITS.minWriteGapSecs),
        allowPublic: DEFAULT_LIMITS.allowPublic,
      });
      logJson(`[Saves] cloud saves switched on for game=${gameId}`, { evt: "save_auto_enable", game: gameId });
      return raw || null;
    } catch (e) {
      // Older canister without getGameTier, or a blip: stay off, try again
      // when the cached "no config" answer expires.
      logError("[Saves] auto-enable failed", e, { evt: "save_err", stage: "auto_enable", game: gameId });
      return null;
    }
  }

  // Private storage key for an account: a hash of the exact identifier the
  // main canister keys the account by (no case folding, so two accounts there
  // can never share saves here). Never sent to clients; public lookups go by
  // nickname instead.
  function playerKeyFor(email) {
    return "acct_" + crypto.createHash("sha256").update("email:" + String(email)).digest("hex");
  }

  // Returns { playerKey, nickname, linked } or { status, message } on failure.
  async function resolveSession(mainActor, token) {
    const now = Date.now();
    const hit = sessions.get(token);
    if (hit && now - hit.at < SESSION_TTL_MS) return hit;
    sessions.delete(token);

    // The profile carries what validateSession doesn't: how the account
    // signed in. One canister update, then cached for SESSION_TTL_MS.
    let result;
    try {
      result = await mainActor.getMyProfileBySession(token);
    } catch (e) {
      logError("[Saves] session check failed", e, { evt: "save_err", stage: "session" });
      return { status: 503, message: "Backend temporarily unavailable" };
    }
    // Every error here (invalid, expired, user not found) means the token is
    // dead: 401 so the SDK's session_expired self-heal fires.
    if (!result?.ok) return { status: 401, message: result?.err || "Invalid session" };

    const profile = result.ok;
    const authType = Object.keys(profile.authType || {})[0] || "external";
    const email = profile.identifier && typeof profile.identifier.email === "string" ? profile.identifier.email : "";
    const linked = (authType === "google" || authType === "apple") && !!email;
    const entry = {
      at: now,
      linked,
      nickname: profile.nickname || "",
      playerKey: linked ? playerKeyFor(email) : null,
    };
    boundedSet(sessions, token, entry, MAX_SESSIONS, (x) => now - x.at >= SESSION_TTL_MS);
    return entry;
  }

  async function gameConfig(gameId) {
    const now = Date.now();
    const hit = configs.get(gameId);
    if (hit && now - hit.at < CONFIG_TTL_MS) return hit.cfg;
    const res = await (await getSavesActor()).getGameConfig(gameId);
    let raw = res && res[0];
    if (!raw) raw = await autoEnableIfAllowed(gameId); // early access default, see the header
    const cfg = raw
      ? {
          enabled: raw.enabled,
          readOnly: raw.readOnly,
          maxSlots: Number(raw.maxSlots),
          maxBytes: Number(raw.maxBytes),
          minWriteGapSecs: Number(raw.minWriteGapSecs),
          allowPublic: raw.allowPublic,
        }
      : null;
    configs.delete(gameId);
    boundedSet(configs, gameId, { at: now, cfg }, MAX_CONFIGS, (x) => now - x.at >= CONFIG_TTL_MS);
    return cfg;
  }

  function metaOut(m) {
    return {
      slot: Number(m.slot),
      version: Number(m.version),
      updatedAtMs: Number(BigInt(m.updatedAt) / 1000000n),
      summary: m.summary,
      public: m.isPublic,
      bytes: Number(m.bytes),
    };
  }

  function saveOut(s) {
    return { ...metaOut(s.meta), data: Buffer.from(s.data).toString("base64") };
  }

  function decodeData(b64) {
    if (typeof b64 !== "string" || b64.length === 0) return null;
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) return null;
    const buf = Buffer.from(b64, "base64");
    return buf.length ? buf : null;
  }

  const noStore = { "Cache-Control": "no-store" };

  // ───────── public read ─────────

  async function handlePublic(gameId, name, slot) {
    if (!enabled) return error(404, "Cloud saves are not available on this server");
    if (!GAME_ID_RE.test(gameId) || !NAME_RE.test(name) || !SLOT_RE.test(slot)) {
      return error(400, "Invalid game ID, player name or slot");
    }
    try {
      const res = await (await getSavesActor()).getPublicSave(gameId, name, BigInt(slot));
      if (!res || !res[0]) return error(404, "No public save for that player and slot");
      // Short edge cache: a visit doesn't need to be fresher than a minute.
      return success(saveOut(res[0]), { "Cache-Control": "public, max-age=60" });
    } catch (e) {
      logError("[Saves] public read failed", e, { evt: "save_err", stage: "public", game: gameId });
      return error(503, "Cloud saves temporarily unavailable", { "Retry-After": "5" });
    }
  }

  // ───────── own saves ─────────

  async function handleOwn({ method, slotPart, body, sessionToken, apiKey, gameId, mainActor }) {
    if (!enabled) return error(404, "Cloud saves are not available on this server");
    if (!sessionToken) {
      return apiKey ? error(403, LINKED_ONLY) : error(401, "Missing session token");
    }
    if (!gameId || !GAME_ID_RE.test(gameId)) return error(400, "Missing or invalid X-Game-ID header");
    if (slotPart !== undefined && !SLOT_RE.test(slotPart)) return error(400, "Invalid slot: use a number from 0 to 7");

    const who = await resolveSession(mainActor, sessionToken);
    if (who.status) return error(who.status, who.message);
    if (!who.linked) return error(403, LINKED_ONLY);

    const player = fp(who.playerKey);
    let cfg;
    let saves;
    try {
      saves = await getSavesActor();
      cfg = await gameConfig(gameId);
    } catch (e) {
      logError("[Saves] config read failed", e, { evt: "save_err", stage: "config", game: gameId });
      return error(503, "Cloud saves temporarily unavailable", { "Retry-After": "5" });
    }
    if (!cfg || !cfg.enabled) return error(403, "Cloud saves are not enabled for this game");

    const limits = {
      maxSlots: cfg.maxSlots,
      maxBytes: cfg.maxBytes,
      minWriteGapSecs: cfg.minWriteGapSecs,
      publicAllowed: cfg.allowPublic,
      readOnly: cfg.readOnly,
    };

    try {
      // GET /saves
      if (method === "GET" && slotPart === undefined) {
        const list = await saves.listSaves(gameId, who.playerKey);
        return success({ limits, saves: list.map(metaOut) }, noStore);
      }

      const slot = BigInt(slotPart);

      // GET /saves/:slot
      if (method === "GET") {
        const res = await saves.getSave(gameId, who.playerKey, slot);
        if (!res || !res[0]) return error(404, "No save in that slot");
        return success(saveOut(res[0]), noStore);
      }

      // DELETE /saves/:slot
      if (method === "DELETE") {
        if (cfg.readOnly) return error(403, "Cloud saves for this game are read-only");
        const removed = await saves.deleteSave(gameId, who.playerKey, slot);
        logJson(`[Saves] DELETE game=${gameId} player=${player} slot=${slotPart}`, { evt: "save_delete", game: gameId, player, slot: Number(slot), removed });
        return success({ deleted: removed }, noStore);
      }

      // PUT /saves/:slot
      if (method === "PUT") {
        if (cfg.readOnly) return error(403, "Cloud saves for this game are read-only");
        if (Number(slot) >= cfg.maxSlots) return error(400, `Invalid slot: this game has ${cfg.maxSlots} slot(s), numbered from 0`);

        const data = decodeData(body.data);
        if (!data) return error(400, "Missing or invalid data: send the save as a base64 string");
        if (data.length > cfg.maxBytes) return error(413, `Save too large: ${data.length} bytes, limit ${cfg.maxBytes}`);

        const ev = body.expectedVersion === undefined || body.expectedVersion === null ? 0 : Number(body.expectedVersion);
        if (!Number.isSafeInteger(ev) || ev < 0) return error(400, "Invalid expectedVersion");

        const summary = typeof body.summary === "string" ? Array.from(body.summary).slice(0, SUMMARY_MAX_CHARS).join("") : "";
        const isPublic = body.public === true;
        if (isPublic && !cfg.allowPublic) return error(403, "Public saves are not enabled for this game");
        if (isPublic && !NAME_RE.test(who.nickname)) return error(400, "Set a nickname before making a save public");

        // Cheap pre-check so a too-eager client doesn't cost a canister call.
        // The canister enforces the same gap, so this is only an optimisation.
        const gapKey = `${gameId}:${who.playerKey}`;
        const now = Date.now();
        const gapMs = cfg.minWriteGapSecs * 1000;
        const last = lastWrite.get(gapKey);
        if (gapMs > 0 && last !== undefined && now - last < gapMs) {
          const retry = Math.max(1, Math.ceil((gapMs - (now - last)) / 1000));
          return error(429, "Saving too often. Try again shortly.", { "Retry-After": String(retry) });
        }

        const result = await saves.putSave(
          gameId, who.playerKey, slot, data, BigInt(ev), summary, isPublic,
          NAME_RE.test(who.nickname) ? [who.nickname] : [],
        );
        const kind = Object.keys(result)[0];
        logJson(`[Saves] PUT game=${gameId} player=${player} slot=${slotPart} bytes=${data.length} result=${kind}`, { evt: "save_put", game: gameId, player, slot: Number(slot), bytes: data.length, result: kind });

        switch (kind) {
          case "ok":
            lastWrite.delete(gapKey);
            boundedSet(lastWrite, gapKey, now, MAX_GAPS, (t) => now - t >= 3600000);
            return success(metaOut(result.ok), noStore);
          case "conflict": {
            // The cloud copy moved on (another device saved). The game shows
            // both summaries, then retries with cloud.version to keep the
            // local copy, or loads the slot to keep the cloud one.
            const stored = result.conflict[0];
            return respond(409, { ok: false, error: "Save conflict: the cloud copy is newer than the one this device loaded", cloud: stored ? metaOut(stored) : null }, noStore);
          }
          case "tooSoon": {
            const retry = Number(result.tooSoon.retryAfterSecs) || 1;
            lastWrite.delete(gapKey);
            boundedSet(lastWrite, gapKey, now - gapMs + retry * 1000, MAX_GAPS, (t) => now - t >= 3600000);
            return error(429, "Saving too often. Try again shortly.", { "Retry-After": String(retry) });
          }
          case "tooLarge":
            return error(413, `Save too large: limit ${Number(result.tooLarge.maxBytes)} bytes`);
          case "badSlot":
            return error(400, `Invalid slot: this game has ${Number(result.badSlot.maxSlots)} slot(s), numbered from 0`);
          case "notEnabled":
            configs.delete(gameId);
            return error(403, "Cloud saves are not enabled for this game");
          case "readOnly":
            configs.delete(gameId);
            return error(403, "Cloud saves for this game are read-only");
          case "publicNotAllowed":
            configs.delete(gameId);
            return error(403, "Public saves are not enabled for this game");
          case "invalid":
            return error(400, String(result.invalid));
          default:
            return error(500, "Unexpected response from the saves canister");
        }
      }

      return error(405, "Method not allowed on /saves");
    } catch (e) {
      logError("[Saves] canister call failed", e, { evt: "save_err", stage: method, game: gameId, player });
      return error(503, "Cloud saves temporarily unavailable", { "Retry-After": "5" });
    }
  }

  // Returns a response for a saves route, or null if the request isn't one.
  async function handle({ method, pathParts, body, sessionToken, apiKey, gameIdHeader, mainActor }) {
    if (pathParts[0] === "saves" && pathParts.length <= 2) {
      return handleOwn({ method, slotPart: pathParts[1], body: body || {}, sessionToken, apiKey, gameId: gameIdHeader, mainActor });
    }
    if (
      method === "GET" && pathParts[0] === "games" && pathParts[2] === "saves" &&
      pathParts[3] === "public" && pathParts.length === 6
    ) {
      return handlePublic(pathParts[1], pathParts[4], pathParts[5]);
    }
    return null;
  }

  // Call on logout so a signed-out token stops working here straight away.
  function forgetSession(token) {
    if (token) sessions.delete(token);
  }

  return { enabled, handle, forgetSession };
}
