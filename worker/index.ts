/**
 * 2fa.lilyco42.top identity service, migrated onto the Lilyco Rapid
 * serverless skeleton (Cloudflare Worker + D1).
 *
 * Storage moved from KV to D1:
 *   identities(username, data, created_at)  JSON user records (TOTP secret,
 *     passkeys, grants, encrypted fields)
 *   secrets(key, value, expires_at)         password hashes, OAuth clients,
 *     authorization codes, access/refresh tokens, replay + rate-limit
 *     counters, pending WebAuthn challenges
 *
 * Business logic (TOTP, passkeys, OAuth/OIDC provider, unified Lilyco
 * login) is unchanged from the KV version; only storage calls differ.
 *
 * Bindings: DB (D1), ASSETS, APP_ORIGIN, RP_ID, RP_NAME, SESSION_SECRET,
 * optional LILYCO_ISSUER / LILYCO_CLIENT_ID.
 */
import { verifyRegistrationResponse, verifyAuthenticationResponse } from "@simplewebauthn/server";

export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  APP_ORIGIN: string;
  RP_ID: string;
  RP_NAME: string;
  SESSION_SECRET: string;
  LILYCO_ISSUER?: string;
  LILYCO_CLIENT_ID?: string;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const SESSION_COOKIE = "2fa_session";
const PENDING_COOKIE = "2fa_pending";
const SESSION_TTL = 7 * 24 * 3600;
const RP_COOKIE_TTL = 300;
const MAX_FAILS = 8;
const WINDOW_SEC = 3600;

interface Field { k: string; v: string; hidden?: boolean }
interface Passkey { id: string; publicKey: string; counter: number; name: string; createdAt: number }
interface Grant { clientId: string; clientName: string; scope: string; createdAt: number }
interface User {
  username: string;
  createdAt: number;
  totpSecret: string;
  recovery: string[];
  passkeys: Passkey[];
  entries: { id: string; name: string; fields: Field[]; notes: string; updatedAt: number }[];
  grants: Grant[];
}
interface Session { u: string; exp: number }
interface Pending { u: string; exp: number; flow: "login" | "register" }

/* ---------------- D1 storage layer ---------------- */
async function kvGet(env: Env, key: string): Promise<string | null> {
  const row = await env.DB.prepare("SELECT value FROM secrets WHERE key=? AND (expires_at IS NULL OR expires_at>?)")
    .bind(key, Math.floor(Date.now() / 1000)).first<{ value: string }>();
  return row?.value ?? null;
}
async function kvPut(env: Env, key: string, value: string, opts?: { expirationTtl?: number }): Promise<void> {
  const expires = opts?.expirationTtl ? Math.floor(Date.now() / 1000) + opts.expirationTtl : null;
  await env.DB.prepare("INSERT INTO secrets(key,value,expires_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, expires_at=excluded.expires_at")
    .bind(key, value, expires).run();
}
async function kvDelete(env: Env, key: string): Promise<void> {
  await env.DB.prepare("DELETE FROM secrets WHERE key=?").bind(key).run();
}
/** Create only if absent (atomic in D1). Returns true when this call created it. */
async function kvPutIfAbsent(env: Env, key: string, value: string, ttl?: number): Promise<boolean> {
  const expires = ttl ? Math.floor(Date.now() / 1000) + ttl : null;
  const res = await env.DB.prepare("INSERT OR IGNORE INTO secrets(key,value,expires_at) VALUES(?,?,?)")
    .bind(key, value, expires).run();
  return (res.meta.changes ?? 0) === 1;
}
async function kvDeleteExpired(env: Env, prefix: string): Promise<void> {
  await env.DB.prepare("DELETE FROM secrets WHERE key LIKE ? AND expires_at IS NOT NULL AND expires_at<=?")
    .bind(prefix + "%", Math.floor(Date.now() / 1000)).run();
}

/* ---------------- base64 / base32 ---------------- */
function b64urlEncode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  const pad = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(s: string): Uint8Array<ArrayBuffer> {
  const clean = s.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const c of clean) {
    value = (value << 5) | B32.indexOf(c); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Uint8Array.from(out);
}

/* ---------------- crypto helpers ---------------- */
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
async function sha256hex(text: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function sha256b64url(s: string): Promise<string> {
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}
function hmacKey(secret: string) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
function timingSafeEqual(a: string, b: string): boolean {
  const x = enc.encode(a), y = enc.encode(b);
  if (x.length !== y.length) return false;
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

/** 6-digit TOTP (RFC 6238), SHA-1, 30 s step. */
async function totp(secret: string, step: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new ArrayBuffer(8);
  new DataView(msg).setBigUint64(0, BigInt(step));
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const off = mac[mac.length - 1] & 0xf;
  const code = ((mac[off] & 0x7f) << 24 | mac[off + 1] << 16 | mac[off + 2] << 8 | mac[off + 3]) % 1_000_000;
  return String(code).padStart(6, "0");
}

/** Returns the matching step not yet used, or null. Allows ±1 step clock skew. */
async function verifyTotp(env: Env, username: string, secret: string, code: string): Promise<number | null> {
  const now = Math.floor(Date.now() / 1000 / 30);
  for (const step of [now, now - 1, now + 1]) {
    if (timingSafeEqual(await totp(secret, step), code)) {
      const replayKey = `otp:${username}:${step}`;
      if (await kvGet(env, replayKey)) return null;
      return step;
    }
  }
  return null;
}
async function markTotpUsed(env: Env, username: string, step: number) {
  await kvPut(env, `otp:${username}:${step}`, "1", { expirationTtl: 90 });
}

/* ---------------- user storage (D1, encrypted) ---------------- */
async function dataKey(secret: string) {
  return crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", enc.encode(secret)), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function loadUser(env: Env, username: string): Promise<User | null> {
  const row = await env.DB.prepare("SELECT data FROM identities WHERE username=?").bind(username).first<{ data: string }>();
  if (!row) return null;
  const { iv, ct } = JSON.parse(row.data) as { iv: string; ct: string };
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64urlDecode(iv) }, await dataKey(env.SESSION_SECRET), b64urlDecode(ct));
  const user = JSON.parse(dec.decode(pt)) as User;
  user.entries ??= [];
  user.grants ??= [];
  user.passkeys ??= [];
  user.recovery ??= [];
  return user;
}
async function saveUser(env: Env, user: User): Promise<void> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await dataKey(env.SESSION_SECRET), enc.encode(JSON.stringify(user)));
  const data = JSON.stringify({ iv: b64urlEncode(iv), ct: b64urlEncode(new Uint8Array(ct)) });
  await env.DB.prepare("INSERT INTO identities(username,data,created_at) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET data=excluded.data")
    .bind(user.username, data, user.createdAt).run();
}

/* ---------------- signed cookies ---------------- */
async function sign(env: Env, payload: object): Promise<string> {
  const body = b64urlEncode(enc.encode(JSON.stringify(payload)));
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(env.SESSION_SECRET), enc.encode(body)));
  return `${body}.${b64urlEncode(mac)}`;
}
async function unsign<T>(env: Env, token: string | undefined): Promise<T | null> {
  if (!token) return null;
  const [body, mac] = token.split(".");
  if (!body || !mac) return null;
  const expect = b64urlEncode(new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(env.SESSION_SECRET), enc.encode(body))));
  if (!timingSafeEqual(mac, expect)) return null;
  const data = JSON.parse(dec.decode(b64urlDecode(body))) as T & { exp: number };
  if (!data.exp || data.exp < Date.now() / 1000) return null;
  return data;
}

/* ---------------- cookies ---------------- */
function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
function serializeCookie(name: string, value: string, opts: { maxAge: number; secure: boolean }): string {
  const parts = [`${name}=${value}`, "Path=/", "HttpOnly", "SameSite=Lax", `Max-Age=${opts.maxAge}`];
  if (opts.secure) parts.push("Secure");
  return parts.join("; ");
}
function cookie(name: string, value: string, maxAge: number, origin: string): string {
  return serializeCookie(name, value, { maxAge, secure: origin.startsWith("https") });
}
async function getSession(env: Env, req: Request): Promise<Session | null> {
  return unsign<Session>(env, parseCookies(req.headers.get("cookie"))[SESSION_COOKIE]);
}
async function withCookies(jsonBody: unknown, status: number, cookies: string[]): Promise<Response> {
  const h = new Headers({ "content-type": "application/json" });
  for (const c of cookies) h.append("set-cookie", c);
  return new Response(JSON.stringify(jsonBody), { status, headers: h });
}

/* ---------------- http helpers ---------------- */
const json = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(data, { status, headers });
async function body<T>(req: Request): Promise<T> {
  try { return (await req.json()) as T; } catch { return {} as T; }
}
function validUsername(u: unknown): u is string {
  return typeof u === "string" && /^[a-z0-9][a-z0-9_-]{2,31}$/.test(u);
}

/* ---------------- rate limit ---------------- */
async function isThrottled(env: Env, ip: string, username?: string): Promise<boolean> {
  const ipCount = Number((await kvGet(env, `rl:${ip}`)) ?? 0);
  if (ipCount >= MAX_FAILS) return true;
  if (username) return Number((await kvGet(env, `rlu:${username}`)) ?? 0) >= MAX_FAILS;
  return false;
}
async function bump(env: Env, key: string) {
  const n = Number((await kvGet(env, key)) ?? 0) + 1;
  await kvPut(env, key, String(n), { expirationTtl: WINDOW_SEC });
}
async function noteFail(env: Env, ip: string, username?: string) {
  await bump(env, `rl:${ip}`);
  if (username) await bump(env, `rlu:${username}`);
}
async function clearFails(env: Env, ip: string, username?: string) {
  await kvDelete(env, `rl:${ip}`);
  if (username) await kvDelete(env, `rlu:${username}`);
}
const MAX_REG_PER_IP = 5;
async function registrationBlocked(env: Env, ip: string): Promise<boolean> {
  return Number((await kvGet(env, `rg:${ip}`)) ?? 0) >= MAX_REG_PER_IP;
}
async function noteRegistration(env: Env, ip: string) {
  await bump(env, `rg:${ip}`);
}

/* ---------------- recovery codes ---------------- */
const ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const normalizeCode = (c: string) => c.replace(/[\s-]/g, "").toUpperCase();
function newRecoveryCodes(n = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < n; i++) {
    let s = "";
    const r = crypto.getRandomValues(new Uint8Array(10));
    for (const b of r) s += ALNUM[b % ALNUM.length];
    codes.push(`${s.slice(0, 5)}-${s.slice(5)}`);
  }
  return codes;
}

/* ---------------- passkey helpers ---------------- */
async function issueChallenge(env: Env, user: string, kind: "reg" | "auth"): Promise<string> {
  const challenge = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  await kvPut(env, `ch:${user}:${kind}`, challenge, { expirationTtl: RP_COOKIE_TTL });
  return challenge;
}
async function takeChallenge(env: Env, user: string, kind: "reg" | "auth"): Promise<string | null> {
  const key = `ch:${user}:${kind}`;
  const v = await kvGet(env, key);
  await kvDelete(env, key);
  return v;
}

/* ---------------- handlers: public ---------------- */
async function handleSession(env: Env, req: Request): Promise<Response> {
  const s = await getSession(env, req);
  if (!s) return json({ username: null });
  const user = await loadUser(env, s.u);
  if (!user) return json({ username: null });
  return json({
    username: user.username,
    passkeys: user.passkeys.length,
    recoveryLeft: user.recovery.length,
    entries: user.entries.length,
  });
}

/** First step of both login and registration: username + password. */
async function handleBegin(env: Env, req: Request): Promise<Response> {
  const ip = req.headers.get("cf-connecting-ip") ?? "0";
  const { username, password } = await body<{ username?: string; password?: string }>(req);
  if (await isThrottled(env, ip, validUsername(username) ? username : undefined)) {
    return json({ error: "尝试次数过多，请稍后再试" }, 429);
  }
  if (!validUsername(username) || !password || password.length < 8) {
    return json({ error: "用户名需 3-32 位小写字母/数字，密码至少 8 位" }, 400);
  }
  const existing = await loadUser(env, username);
  const pwHash = await sha256hex(`pw:${username}:${password}`);
  if (!existing) {
    if (await registrationBlocked(env, ip)) return json({ error: "注册过于频繁，请稍后再试" }, 429);
    await noteRegistration(env, ip);
    const user: User = {
      username,
      createdAt: Date.now(),
      totpSecret: base32Encode(crypto.getRandomValues(new Uint8Array(20))),
      recovery: [],
      passkeys: [],
      entries: [],
      grants: [],
    };
    const codes = newRecoveryCodes();
    user.recovery = await Promise.all(codes.map(c => sha256hex(normalizeCode(c))));
    await kvPut(env, `pw:${username}`, pwHash);
    await saveUser(env, user);
    const pending = await sign(env, { u: username, exp: Math.floor(Date.now() / 1000) + 900, flow: "register" });
    return json(
      { flow: "register", otpauth: otpauthUri(env, user), recoveryCodes: codes },
      200,
      { "set-cookie": cookie(PENDING_COOKIE, pending, 900, env.APP_ORIGIN) },
    );
  }
  const stored = await kvGet(env, `pw:${username}`);
  if (!stored || !timingSafeEqual(stored, pwHash)) {
    await noteFail(env, ip, username);
    return json({ error: "用户名或密码错误" }, 401);
  }
  const pending = await sign(env, { u: username, exp: Math.floor(Date.now() / 1000) + 900, flow: "login" });
  return json(
    { flow: "login", hasPasskey: existing.passkeys.length > 0 },
    200,
    { "set-cookie": cookie(PENDING_COOKIE, pending, 900, env.APP_ORIGIN) },
  );
}

function otpauthUri(env: Env, user: User): string {
  const label = encodeURIComponent(`${env.RP_NAME}:${user.username}`);
  const params = new URLSearchParams({
    secret: user.totpSecret, issuer: env.RP_NAME, algorithm: "SHA1", digits: "6", period: "30",
  });
  return `otpauth://totp/${label}?${params}`;
}

/** Second step: TOTP code (or recovery code) → session. */
async function handleVerify(env: Env, req: Request): Promise<Response> {
  const ip = req.headers.get("cf-connecting-ip") ?? "0";
  const pending = await unsign<Pending>(env, parseCookies(req.headers.get("cookie"))[PENDING_COOKIE]);
  if (!pending) return json({ error: "登录流程已过期，请重新开始" }, 401);
  if (await isThrottled(env, ip, pending.u)) return json({ error: "尝试次数过多，请稍后再试" }, 429);
  const { code } = await body<{ code?: string }>(req);
  const user = await loadUser(env, pending.u);
  if (!user || !code) return json({ error: "缺少验证码" }, 400);

  const cleaned = normalizeCode(code);
  let ok = false;
  if (/^\d{6}$/.test(cleaned)) {
    const step = await verifyTotp(env, user.username, user.totpSecret, cleaned);
    if (step !== null) {
      await markTotpUsed(env, user.username, step);
      ok = true;
    }
  } else {
    const h = await sha256hex(cleaned);
    const idx = user.recovery.findIndex(r => timingSafeEqual(r, h));
    if (idx >= 0) {
      user.recovery.splice(idx, 1);
      await saveUser(env, user);
      ok = true;
    }
  }
  if (!ok) {
    await noteFail(env, ip, user.username);
    return json({ error: "验证码不正确或已使用" }, 401);
  }
  await clearFails(env, ip, user.username);
  const session = await sign(env, { u: user.username, exp: Math.floor(Date.now() / 1000) + SESSION_TTL });
  return withCookies({ ok: true, username: user.username }, 200, [
    cookie(SESSION_COOKIE, session, SESSION_TTL, env.APP_ORIGIN),
    cookie(PENDING_COOKIE, "", 0, env.APP_ORIGIN),
  ]);
}

async function handleLogout(env: Env): Promise<Response> {
  return json({ ok: true }, 200, { "set-cookie": cookie(SESSION_COOKIE, "", 0, env.APP_ORIGIN) });
}

/* ---------------- handlers: authenticated ---------------- */
async function requireUser(env: Env, req: Request): Promise<{ user: User; session: Session } | Response> {
  const session = await getSession(env, req);
  if (!session) return json({ error: "未登录" }, 401);
  const user = await loadUser(env, session.u);
  if (!user) return json({ error: "未登录" }, 401);
  return { user, session };
}

async function handleEntries(req: Request, env: Env, id?: string): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  const m = req.method;

  if (!id && m === "GET") return json({ entries: user.entries });

  if (!id && m === "POST") {
    const { name, fields, notes } = await body<{ name?: string; fields?: Field[]; notes?: string }>(req);
    const entry = {
      id: crypto.randomUUID(),
      name: (name ?? "").toString().slice(0, 200),
      fields: (fields ?? []).slice(0, 50).map(f => ({ k: String(f.k ?? "").slice(0, 100), v: String(f.v ?? "").slice(0, 5000), hidden: !!f.hidden })),
      notes: (notes ?? "").toString().slice(0, 20000),
      updatedAt: Date.now(),
    };
    user.entries.unshift(entry);
    await saveUser(env, user);
    return json(entry, 201);
  }

  const idx = user.entries.findIndex(e => e.id === id);
  if (idx < 0) return json({ error: "条目不存在" }, 404);

  if (m === "PUT") {
    const { name, fields, notes } = await body<{ name?: string; fields?: Field[]; notes?: string }>(req);
    const entry = user.entries[idx];
    if (typeof name === "string") entry.name = name.slice(0, 200);
    if (typeof notes === "string") entry.notes = notes.slice(0, 20000);
    if (Array.isArray(fields)) {
      entry.fields = fields.slice(0, 50).map(f => ({ k: String(f.k ?? "").slice(0, 100), v: String(f.v ?? "").slice(0, 5000), hidden: !!f.hidden }));
    }
    entry.updatedAt = Date.now();
    await saveUser(env, user);
    return json(entry);
  }
  if (m === "DELETE") {
    user.entries.splice(idx, 1);
    await saveUser(env, user);
    return json({ ok: true });
  }
  return json({ error: "不支持的请求" }, 405);
}

async function handlePasskeyList(req: Request, env: Env): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  return json({ passkeys: who.user.passkeys.map(p => ({ id: p.id, name: p.name, createdAt: p.createdAt })) });
}

async function handlePasskeyRegisterOptions(req: Request, env: Env): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  const challenge = await issueChallenge(env, user.username, "reg");
  return json({
    rp: { id: env.RP_ID, name: env.RP_NAME },
    user: { id: b64urlEncode(enc.encode(user.username)), name: user.username, displayName: user.username },
    challenge,
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    excludeCredentials: user.passkeys.map(p => ({ id: p.id, type: "public-key" })),
    authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
    timeout: 60000,
    attestation: "none",
  });
}

async function handlePasskeyRegisterVerify(req: Request, env: Env): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  const expectedChallenge = await takeChallenge(env, user.username, "reg");
  if (!expectedChallenge) return json({ error: "验证已过期，请重试" }, 400);
  const { response, name } = await body<{ response?: unknown; name?: string }>(req);
  try {
    const result = await verifyRegistrationResponse({
      response: response as never,
      expectedChallenge,
      expectedOrigin: env.APP_ORIGIN,
      expectedRPID: env.RP_ID,
      requireUserVerification: false,
    });
    if (!result.verified || !result.registrationInfo) return json({ error: "验证失败" }, 400);
    const cred = result.registrationInfo.credential;
    user.passkeys.push({
      id: cred.id,
      publicKey: b64urlEncode(cred.publicKey),
      counter: cred.counter,
      name: (name ?? "通行密钥").toString().slice(0, 60),
      createdAt: Date.now(),
    });
    await saveUser(env, user);
    return json({ ok: true });
  } catch (e) {
    return json({ error: "验证失败：" + (e as Error).message }, 400);
  }
}

async function handlePasskeyLoginOptions(req: Request, env: Env): Promise<Response> {
  const { username } = await body<{ username?: string }>(req);
  if (!validUsername(username)) return json({ error: "用户名无效" }, 400);
  const user = await loadUser(env, username);
  if (!user || !user.passkeys.length) return json({ error: "该账号没有通行密钥" }, 404);
  const challenge = await issueChallenge(env, username, "auth");
  return json({
    challenge,
    rpId: env.RP_ID,
    allowCredentials: user.passkeys.map(p => ({ id: p.id, type: "public-key" })),
    userVerification: "preferred",
    timeout: 60000,
  });
}

async function handlePasskeyLoginVerify(req: Request, env: Env): Promise<Response> {
  const ip = req.headers.get("cf-connecting-ip") ?? "0";
  const { username, response } = await body<{ username?: string; response?: { id?: string } }>(req);
  if (await isThrottled(env, ip, validUsername(username) ? username : undefined)) {
    return json({ error: "尝试次数过多，请稍后再试" }, 429);
  }
  if (!validUsername(username) || !response?.id) return json({ error: "请求无效" }, 400);
  const user = await loadUser(env, username);
  const passkey = user?.passkeys.find(p => p.id === response.id);
  if (!user || !passkey) return json({ error: "凭据不存在" }, 404);
  const expectedChallenge = await takeChallenge(env, username, "auth");
  if (!expectedChallenge) return json({ error: "验证已过期，请重试" }, 400);
  try {
    const result = await verifyAuthenticationResponse({
      response: response as never,
      expectedChallenge,
      expectedOrigin: env.APP_ORIGIN,
      expectedRPID: env.RP_ID,
      credential: { id: passkey.id, publicKey: b64urlDecode(passkey.publicKey), counter: passkey.counter },
      requireUserVerification: false,
    });
    if (!result.verified) return json({ error: "通行密钥验证失败" }, 401);
    passkey.counter = result.authenticationInfo.newCounter;
    await saveUser(env, user);
    await clearFails(env, ip, username);
    const session = await sign(env, { u: username, exp: Math.floor(Date.now() / 1000) + SESSION_TTL });
    return json({ ok: true }, 200, { "set-cookie": cookie(SESSION_COOKIE, session, SESSION_TTL, env.APP_ORIGIN) });
  } catch (e) {
    await noteFail(env, ip, username);
    return json({ error: "通行密钥验证失败：" + (e as Error).message }, 401);
  }
}

async function handlePasskeyDelete(req: Request, env: Env, id: string): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  user.passkeys = user.passkeys.filter(p => p.id !== id);
  await saveUser(env, user);
  return json({ ok: true });
}

async function handleRecoveryRotate(req: Request, env: Env): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  const codes = newRecoveryCodes();
  user.recovery = await Promise.all(codes.map(c => sha256hex(normalizeCode(c))));
  await saveUser(env, user);
  return json({ codes });
}

/* ---------------- unified Lilyco account (moji issuer) ---------------- */
function unifiedEnabled(env: Env): boolean {
  return !!(env.LILYCO_ISSUER && env.LILYCO_CLIENT_ID);
}
const lycoKey = (uuid: string) => `lyco:${uuid.toLowerCase()}`;
const LYCO_CB_COOKIE = "2fa_lyco_cb";
const randomB64u = (n = 32) => b64urlEncode(crypto.getRandomValues(new Uint8Array(n)));

async function handleLycoStart(env: Env, req: Request): Promise<Response> {
  if (!unifiedEnabled(env)) return json({ error: "未配置统一账号" }, 503);
  const state = randomB64u(32);
  const verifier = randomB64u(32);
  const challenge = await sha256b64url(verifier);
  const target = new URL(`${env.LILYCO_ISSUER}/authorize`);
  target.searchParams.set("client_id", env.LILYCO_CLIENT_ID!);
  target.searchParams.set("state", state);
  target.searchParams.set("code_challenge", challenge);
  const payload = await sign(env, { s: state, v: verifier, exp: Math.floor(Date.now() / 1000) + 600 });
  return json({ url: target.toString() }, 200, {
    "set-cookie": cookie(LYCO_CB_COOKIE, payload, 600, env.APP_ORIGIN),
  });
}

async function handleLycoCallback(env: Env, req: Request): Promise<Response> {
  if (!unifiedEnabled(env)) return json({ error: "未配置统一账号" }, 503);
  const q = new URL(req.url).searchParams;
  const code = q.get("code") ?? "";
  const state = q.get("state") ?? "";
  const pending = await unsign<{ s: string; v: string }>(env, parseCookies(req.headers.get("cookie"))[LYCO_CB_COOKIE]);
  if (!pending || !code || !timingSafeEqual(state, pending.s)) {
    return json({ error: "统一登录已失效，请重试" }, 401);
  }
  const res = await fetch(`${env.LILYCO_ISSUER}/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_id: env.LILYCO_CLIENT_ID, code, code_verifier: pending.v }),
  });
  const data = await res.json().catch(() => ({})) as { id?: string; error?: string };
  if (!res.ok || typeof data.id !== "string" || !/^[0-9a-f-]{36}$/i.test(data.id)) {
    return json({ error: data.error ?? "统一登录失败" }, 401);
  }
  const username = lycoKey(data.id);
  if (!(await loadUser(env, username))) {
    await kvPut(env, `pw:${username}`, await sha256hex(`lyco:${data.id}:${env.SESSION_SECRET}`));
    await saveUser(env, {
      username, createdAt: Date.now(),
      totpSecret: base32Encode(crypto.getRandomValues(new Uint8Array(20))),
      recovery: [], passkeys: [], entries: [], grants: [],
    });
  }
  const session = await sign(env, { u: username, exp: Math.floor(Date.now() / 1000) + SESSION_TTL });
  return withCookies({ ok: true, username }, 200, [
    cookie(SESSION_COOKIE, session, SESSION_TTL, env.APP_ORIGIN),
    cookie(LYCO_CB_COOKIE, "", 0, env.APP_ORIGIN),
  ]);
}

/* ---------------- OAuth 2.0 / OIDC provider ---------------- */
const ACCESS_TTL = 3600;
const REFRESH_TTL = 30 * 24 * 3600;
const CODE_TTL = 300;
const SUPPORTED_SCOPES = ["openid", "profile", "email"];
const SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: "确认你的身份",
  profile: "读取你的用户名和头像信息",
  email: "读取你的邮箱地址",
};
const REDIRECT_RE = /^https?:\/\/[^\s"'<>]+$/;

interface OAuthClient {
  clientId: string;
  secretHash: string;
  name: string;
  redirectUris: string[];
  owner: string;
  createdAt: number;
}
interface AuthCode { c: string; u: string; ch: string; s: string; n: string; e: number }

async function loadClient(env: Env, id: string): Promise<OAuthClient | null> {
  const raw = await kvGet(env, `client:${id}`);
  return raw ? (JSON.parse(raw) as OAuthClient) : null;
}
function parseScopes(raw: string | null): string[] {
  const list = (raw ?? "").split(/\s+/).filter(Boolean);
  const valid = list.filter(s => SUPPORTED_SCOPES.includes(s));
  if (!valid.includes("openid")) valid.unshift("openid");
  return [...new Set(valid)];
}
function redirectError(target: string, error: string, state: string | null): Response {
  const u = new URL(target);
  u.searchParams.set("error", error);
  if (state) u.searchParams.set("state", state);
  return Response.redirect(u.toString(), 302);
}

/** Ed25519 signing key for ID tokens, stored once in D1. */
async function idTokenKey(env: Env) {
  const existing = await kvGet(env, "oidc:signing");
  if (existing) return JSON.parse(existing) as { d: string; x: string };
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const privJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const stored = { d: privJwk.d!, x: pubJwk.x! };
  if (await kvPutIfAbsent(env, "oidc:signing", JSON.stringify(stored))) return stored;
  // another request won the race
  return JSON.parse((await kvGet(env, "oidc:signing"))!) as { d: string; x: string };
}
async function signIdToken(env: Env, claims: Record<string, unknown>): Promise<string> {
  const { d, x } = await idTokenKey(env);
  const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", d, x }, { name: "Ed25519" }, false, ["sign"]);
  const header = b64urlEncode(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: "k1" })));
  const payload = b64urlEncode(enc.encode(JSON.stringify(claims)));
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, enc.encode(`${header}.${payload}`));
  return `${header}.${payload}.${b64urlEncode(new Uint8Array(sig))}`;
}
async function jwks(env: Env): Promise<Response> {
  const { x } = await idTokenKey(env);
  return json({ keys: [{ kty: "OKP", crv: "Ed25519", x, kid: "k1", alg: "EdDSA", use: "sig" }] }, 200, {
    "cache-control": "public, max-age=300",
  });
}

async function handleAuthorize(env: Env, req: Request): Promise<Response> {
  const u = new URL(req.url);
  const q = u.searchParams;
  const clientId = q.get("client_id") ?? "";
  const redirectUri = q.get("redirect_uri") ?? "";
  const state = q.get("state");
  const client = await loadClient(env, clientId);
  if (!client) return new Response("未知的应用（client_id）", { status: 400 });
  if (!client.redirectUris.includes(redirectUri)) return new Response("redirect_uri 与登记的不一致", { status: 400 });
  if (q.get("response_type") !== "code") return redirectError(redirectUri, "unsupported_response_type", state);
  const challenge = q.get("code_challenge");
  if (!challenge || q.get("code_challenge_method") !== "S256") return redirectError(redirectUri, "invalid_request", state);
  const scope = parseScopes(q.get("scope")).join(" ");
  const nonce = q.get("nonce") ?? "";

  const session = await getSession(env, req);
  const user = session ? await loadUser(env, session.u) : null;
  if (!user) {
    return Response.redirect(`${env.APP_ORIGIN}/?return=${encodeURIComponent(u.pathname + u.search)}`, 302);
  }

  const consent = q.get("consent");
  const granted = user.grants.find(g => g.clientId === clientId);
  if (consent !== "1" && !granted) {
    return Response.redirect(`${env.APP_ORIGIN}/?consent=${encodeURIComponent(u.pathname + u.search)}`, 302);
  }

  const code = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const rec: AuthCode = { c: clientId, u: user.username, ch: challenge, s: scope, n: nonce, e: Math.floor(Date.now() / 1000) + CODE_TTL };
  await kvPut(env, `code:${code}`, JSON.stringify(rec), { expirationTtl: CODE_TTL });

  if (!granted) {
    user.grants.push({ clientId, clientName: client.name, scope, createdAt: Date.now() });
    await saveUser(env, user);
  }

  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state !== null) target.searchParams.set("state", state);
  return Response.redirect(target.toString(), 302);
}

async function handleToken(env: Env, req: Request): Promise<Response> {
  const ct = req.headers.get("content-type") ?? "";
  let form: Record<string, string> = {};
  if (ct.includes("application/x-www-form-urlencoded")) {
    form = Object.fromEntries(new URLSearchParams(await req.text()));
  } else if (ct.includes("application/json")) {
    form = (await body<Record<string, string>>(req)) ?? {};
  }
  const clientId = form.client_id ?? "";
  const secret = form.client_secret ?? "";
  const client = await loadClient(env, clientId);
  if (!client || !timingSafeEqual(client.secretHash, await sha256b64url(secret))) {
    return json({ error: "invalid_client" }, 401);
  }

  if (form.grant_type === "authorization_code") {
    const code = form.code ?? "";
    const raw = await kvGet(env, `code:${code}`);
    if (!raw) return json({ error: "invalid_grant", error_description: "授权码无效或已过期" }, 400);
    await kvDelete(env, `code:${code}`); // authorization codes are one-time
    const rec = JSON.parse(raw) as AuthCode;
    if (rec.c !== clientId || rec.e < Date.now() / 1000) return json({ error: "invalid_grant" }, 400);
    const verifier = form.code_verifier ?? "";
    if (!verifier || !timingSafeEqual(rec.ch, await sha256b64url(verifier))) {
      return json({ error: "invalid_grant", error_description: "PKCE 校验失败" }, 400);
    }
    return json(await issueTokens(env, client, rec.u, rec.s, rec.n));
  }

  if (form.grant_type === "refresh_token") {
    const raw = await kvGet(env, `refresh:${form.refresh_token ?? ""}`);
    if (!raw) return json({ error: "invalid_grant" }, 400);
    const rec = JSON.parse(raw) as { c: string; u: string; s: string };
    if (rec.c !== clientId) return json({ error: "invalid_grant" }, 400);
    await kvDelete(env, `refresh:${form.refresh_token}`);
    return json(await issueTokens(env, client, rec.u, rec.s, ""));
  }

  return json({ error: "unsupported_grant_type" }, 400);
}

async function issueTokens(env: Env, client: OAuthClient, username: string, scope: string, nonce: string) {
  const access = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const refresh = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const scopes = scope.split(" ").filter(Boolean);
  await kvPut(env, `access:${access}`, JSON.stringify({ c: client.clientId, u: username, s: scopes }), { expirationTtl: ACCESS_TTL });
  await kvPut(env, `refresh:${refresh}`, JSON.stringify({ c: client.clientId, u: username, s: scope }), { expirationTtl: REFRESH_TTL });

  const now = Math.floor(Date.now() / 1000);
  const out: Record<string, unknown> = {
    access_token: access,
    token_type: "Bearer",
    expires_in: ACCESS_TTL,
    refresh_token: refresh,
    scope: scopes.join(" "),
  };
  if (scopes.includes("openid")) {
    const user = await loadUser(env, username);
    const claims: Record<string, unknown> = {
      iss: env.APP_ORIGIN, sub: username, aud: client.clientId, iat: now, exp: now + ACCESS_TTL,
    };
    if (nonce) claims.nonce = nonce;
    if (scopes.includes("profile")) claims.preferred_username = username;
    if (scopes.includes("email") && user) claims.email = `${username}@lilyco42.top`;
    out.id_token = await signIdToken(env, claims);
  }
  return out;
}

async function handleUserinfo(env: Env, req: Request): Promise<Response> {
  const auth = req.headers.get("authorization") ?? "";
  const token = auth.replace(/^Bearer\s+/i, "");
  const raw = token ? await kvGet(env, `access:${token}`) : null;
  if (!raw) return json({ error: "invalid_token" }, 401, { "www-authenticate": 'Bearer error="invalid_token"' });
  const { u, s } = JSON.parse(raw) as { u: string; s: string[] };
  const out: Record<string, unknown> = { sub: u };
  if (s.includes("profile")) out.preferred_username = u;
  if (s.includes("email")) out.email = `${u}@lilyco42.top`;
  return json(out, 200, { "cache-control": "no-store" });
}

/* app management (logged-in owner) */
async function handleClients(req: Request, env: Env, id?: string): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  const ownedRaw = await kvGet(env, `owned:${user.username}`);
  const owned = ownedRaw ? (JSON.parse(ownedRaw) as string[]) : [];
  if (!id && req.method === "GET") {
    const apps = (await Promise.all(owned.map(async i => {
      const c = await loadClient(env, i);
      return c ? { clientId: c.clientId, name: c.name, redirectUris: c.redirectUris, createdAt: c.createdAt } : null;
    }))).filter(Boolean);
    return json({ apps });
  }
  if (!id && req.method === "POST") {
    const { name, redirectUris } = await body<{ name?: string; redirectUris?: string[] }>(req);
    const uris = [...new Set((redirectUris ?? []).map(s => String(s).trim()).filter(Boolean))];
    if (!name?.trim() || uris.length === 0) return json({ error: "请填写应用名称和至少一个回调地址" }, 400);
    if (!uris.every(u => REDIRECT_RE.test(u))) return json({ error: "回调地址必须是 http(s):// 开头的完整 URL" }, 400);
    const clientId = `lc_${b64urlEncode(crypto.getRandomValues(new Uint8Array(9)))}`;
    const secret = `lcs_${b64urlEncode(crypto.getRandomValues(new Uint8Array(24)))}`;
    const client: OAuthClient = {
      clientId, secretHash: await sha256b64url(secret), name: name.trim().slice(0, 80),
      redirectUris: uris, owner: user.username, createdAt: Date.now(),
    };
    await kvPut(env, `client:${clientId}`, JSON.stringify(client));
    owned.push(clientId);
    await kvPut(env, `owned:${user.username}`, JSON.stringify(owned));
    return json({ clientId, clientSecret: secret, name: client.name, redirectUris: uris }, 201);
  }
  const target = id ? await loadClient(env, id) : null;
  if (!target || target.owner !== user.username) return json({ error: "应用不存在" }, 404);
  if (req.method === "DELETE") {
    await kvPut(env, `owned:${user.username}`, JSON.stringify(owned.filter(x => x !== id)));
    await kvDelete(env, `client:${id}`);
    return json({ ok: true });
  }
  return json({ error: "不支持的请求" }, 405);
}

async function handleGrants(req: Request, env: Env, clientId?: string): Promise<Response> {
  const who = await requireUser(env, req);
  if (who instanceof Response) return who;
  const { user } = who;
  if (req.method === "GET") return json({ grants: user.grants });
  if (req.method === "DELETE" && clientId) {
    user.grants = user.grants.filter(g => g.clientId !== clientId);
    await saveUser(env, user);
    return json({ ok: true });
  }
  return json({ error: "不支持的请求" }, 405);
}

async function handleClientInfo(env: Env, req: Request): Promise<Response> {
  const u = new URL(req.url);
  const client = await loadClient(env, u.searchParams.get("client_id") ?? "");
  if (!client) return json({ error: "未知的应用" }, 404);
  const scopes = parseScopes(u.searchParams.get("scope")).map(s => ({ scope: s, description: SCOPE_DESCRIPTIONS[s] ?? s }));
  return json({ name: client.name, clientId: client.clientId, scopes }, 200, { "cache-control": "no-store" });
}

async function discovery(env: Env, req: Request): Promise<Response> {
  const iss = env.APP_ORIGIN || new URL(req.url).origin;
  return json({
    issuer: iss,
    authorization_endpoint: `${iss}/oauth/authorize`,
    token_endpoint: `${iss}/oauth/token`,
    userinfo_endpoint: `${iss}/oauth/userinfo`,
    jwks_uri: `${iss}/oauth/jwks.json`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["EdDSA"],
    scopes_supported: SUPPORTED_SCOPES,
    token_endpoint_auth_methods_supported: ["client_secret_post"],
    code_challenge_methods_supported: ["S256"],
  }, 200, { "cache-control": "public, max-age=300" });
}

/* ---------------- router ---------------- */
export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    const m = req.method;
    try {
      const oauthPath = p.replace(/^\/api(\/oauth)/, "$1");
      if (oauthPath === "/oauth/authorize" && m === "GET") return await handleAuthorize(env, req);
      if (oauthPath === "/oauth/token" && m === "POST") return await handleToken(env, req);
      if (oauthPath === "/oauth/userinfo" && m === "GET") return await handleUserinfo(env, req);
      if (oauthPath === "/oauth/client" && m === "GET") return await handleClientInfo(env, req);
      if (oauthPath === "/oauth/jwks.json" && m === "GET") return await jwks(env);
      if (oauthPath === "/oauth/.well-known/openid-configuration" && m === "GET") return await discovery(env, req);
      if (p.startsWith("/api/")) {
        if (p === "/api/session" && m === "GET") return await handleSession(env, req);
        if (p === "/api/begin" && m === "POST") return await handleBegin(env, req);
        if (p === "/api/verify" && m === "POST") return await handleVerify(env, req);
        if (p === "/api/logout" && m === "POST") return await handleLogout(env);
        if (p === "/api/lyco/start" && m === "POST") return await handleLycoStart(env, req);
        if (p === "/api/lyco/callback" && m === "GET") return await handleLycoCallback(env, req);
        if (p === "/api/entries" || p === "/api/entries/") {
          if (m === "GET" || m === "POST") return await handleEntries(req, env);
        }
        const entryMatch = p.match(/^\/api\/entries\/([\w-]{1,64})$/);
        if (entryMatch) return await handleEntries(req, env, entryMatch[1]);
        if (p === "/api/passkeys" && m === "GET") return await handlePasskeyList(req, env);
        const pkDel = p.match(/^\/api\/passkeys\/(.+)$/);
        if (pkDel && m === "DELETE") return await handlePasskeyDelete(req, env, decodeURIComponent(pkDel[1]));
        if (p === "/api/passkey/register/options" && m === "POST") return await handlePasskeyRegisterOptions(req, env);
        if (p === "/api/passkey/register/verify" && m === "POST") return await handlePasskeyRegisterVerify(req, env);
        if (p === "/api/passkey/login/options" && m === "POST") return await handlePasskeyLoginOptions(req, env);
        if (p === "/api/passkey/login/verify" && m === "POST") return await handlePasskeyLoginVerify(req, env);
        if (p === "/api/recovery/rotate" && m === "POST") return await handleRecoveryRotate(req, env);
        if (p === "/api/clients" && (m === "GET" || m === "POST")) return await handleClients(req, env);
        const clientMatch = p.match(/^\/api\/clients\/([\w-]{1,64})$/);
        if (clientMatch && m === "DELETE") return await handleClients(req, env, clientMatch[1]);
        if (p === "/api/grants" && m === "GET") return await handleGrants(req, env);
        const grantMatch = p.match(/^\/api\/grants\/([\w-]{1,64})$/);
        if (grantMatch && m === "DELETE") return await handleGrants(req, env, grantMatch[1]);
        return json({ error: "接口不存在" }, 404);
      }
      if (p === "/") {
        const root = new URL(req.url);
        root.pathname = "/index.html";
        return await env.ASSETS.fetch(new Request(root, req));
      }
      return await env.ASSETS.fetch(req);
    } catch (e) {
      return json({ error: "服务异常：" + (e as Error).message }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
