import { createClient, type SupabaseClient } from "npm:@supabase/supabase-js@2";

const ALLOWED_ORIGINS = (Deno.env.get("ALLOWED_ORIGIN") || "https://borys-08.github.io")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const RESERVED_OWNER_NAMES = (Deno.env.get("RESERVED_OWNER_NAMES") || "")
  .split(",")
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

function buildHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("origin") || "";
  const allowOrigin = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-vault-token",
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Vary": "Origin",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  };
}

const json = (req: Request, data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...buildHeaders(req), "Content-Type": "application/json" },
  });

let cachedClient: SupabaseClient | null = null;
function getSupabase(): SupabaseClient {
  if (cachedClient) return cachedClient;
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) throw new Error("Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY");
  cachedClient = createClient(url, key);
  return cachedClient;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const PBKDF2_ITERS = 100_000;
const LOCKOUT_ACTOR_MAX = 5;       // 5 fails for same (IP + Name) -> 15 min lock
const LOCKOUT_IP_GLOBAL_MAX = 15;  // 15 fails across any names on same IP -> 15 min lock (Campus NAT safe)
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000;
const MAX_DOC_BYTES = 5 * 1024 * 1024;        // 5 MB per Word doc
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;    // 50 MB per binary upload
const MAX_VAULT_BYTES = 920 * 1024 * 1024;    // 920 MB safety quota (below 1 GB free bucket cap)
const MAX_USER_UPLOADS_15M = 30;              // Anti-spam upload cap per IP per 15 min
const TRASH_PREFIX = "__trash__/";
const FOLDER_MARKER_FILE = ".folder";
const FOLDER_MARKER_MIME = "application/x-vault-folder";
const FORCE_DOWNLOAD_MIMES = new Set([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/javascript",
  "application/javascript",
  "text/xml",
]);

// Ephemeral per-isolate sliding window for AI chat (zero DB persistence for AI privacy)
const aiHits = new Map<string, number[]>();
function isAiRateLimited(key: string, limit = 60, windowMs = 10 * 60 * 1000): boolean {
  const now = Date.now();
  const recent = (aiHits.get(key) || []).filter((t) => now - t < windowMs);
  if (recent.length >= limit) {
    aiHits.set(key, recent);
    return true;
  }
  recent.push(now);
  aiHits.set(key, recent);
  return false;
}

function toB64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64Url(str: string) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));
  const keyMat = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERS, hash: "SHA-256" },
    keyMat,
    256,
  );
  return `pbkdf2$${PBKDF2_ITERS}$${toB64Url(salt)}$${toB64Url(new Uint8Array(bits))}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  if (!stored) return false;
  if (stored.startsWith("pbkdf2$")) {
    const parts = stored.split("$");
    if (parts.length !== 4) return false;
    const iters = Number(parts[1]);
    if (!Number.isInteger(iters) || iters < 10_000 || iters > 500_000) return false;
    try {
      const salt = fromB64Url(parts[2]);
      const keyMat = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
      const bits = await crypto.subtle.deriveBits(
        { name: "PBKDF2", salt, iterations: iters, hash: "SHA-256" },
        keyMat,
        256,
      );
      return safeEqual(toB64Url(new Uint8Array(bits)), parts[3]);
    } catch {
      return false;
    }
  }
  if (stored.length === 64) {
    return safeEqual(await sha256Hex(password), stored.toLowerCase());
  }
  return false;
}

async function passwordVersion(cfg: Record<string, unknown>): Promise<string> {
  const material = `${String(cfg.access_hash || "")}:${String(cfg.edit_hash || "")}`;
  return (await sha256Hex(material)).slice(0, 16);
}

async function signToken(
  payload: { name: string; role: "viewer" | "owner"; v: string },
  secret: string,
): Promise<string> {
  const data = toB64Url(enc.encode(JSON.stringify({ ...payload, exp: Date.now() + 1000 * 60 * 60 * 4 })));
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(data)));
  return `${data}.${toB64Url(sig)}`;
}

async function verifyToken(token: string | null, secret: string, expectedVer: string) {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  try {
    const [data, sig] = parts;
    const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("HMAC", key, fromB64Url(sig), enc.encode(data));
    if (!ok) return null;
    const parsed = JSON.parse(dec.decode(fromB64Url(data)));
    if (
      typeof parsed?.name !== "string" ||
      (parsed?.role !== "viewer" && parsed?.role !== "owner") ||
      typeof parsed?.exp !== "number" ||
      typeof parsed?.v !== "string"
    ) {
      return null;
    }
    if (parsed.exp <= Date.now()) return null;
    if (!safeEqual(parsed.v, expectedVer)) return null;
    return parsed as { name: string; role: "viewer" | "owner"; exp: number; v: string };
  } catch {
    return null;
  }
}

function getIp(req: Request): string {
  return (
    req.headers.get("cf-connecting-ip")?.trim() ||
    req.headers.get("x-real-ip")?.trim() ||
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown"
  );
}

function parseId(val: unknown): string | null {
  if (typeof val !== "string" && typeof val !== "number") return null;
  const s = String(val).trim();
  return s.length > 0 && s.length <= 64 ? s : null;
}

// Strict login-name folder derivation (ALWAYS from verified JWT session.name — zero client override)
function getUserFolder(sessionName: string): { displayFolder: string; storageSlug: string } {
  const cleaned = String(sessionName || "")
    .replace(/[\\/\x00-\x1f\x7f]+/g, " ")
    .replace(/\.\./g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 60);
  const displayFolder = cleaned && !cleaned.startsWith("__trash__") ? cleaned : "User";
  const storageSlug = displayFolder.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "_") || "User";
  return { displayFolder, storageSlug };
}

function getBaseFileName(rawName: unknown, fallback = "Untitled"): string {
  const s = String(rawName || fallback).trim();
  const tail = s.split(/[\\/]/).pop()?.trim() || fallback;
  const clean = tail.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 140).trim();
  return clean || fallback;
}

// Sanitize nested Windows-Explorer-style relative path (e.g. "Sem 6/DBMS/Unit 1.pdf")
function sanitizeRelativePath(raw: unknown): string {
  const segs = String(raw || "")
    .replace(/\\/g, "/")
    .split("/")
    .map((seg) => seg.replace(/[\x00-\x1f\x7f]/g, "").trim())
    .filter((seg) => seg.length > 0 && seg !== "." && seg !== ".." && seg !== "__trash__");
  return segs.join("/").slice(0, 220);
}

function isReservedOwnerFolder(displayFolder: string, role: string): boolean {
  if (role === "owner") return false;
  return RESERVED_OWNER_NAMES.includes(displayFolder.toLowerCase());
}

function parseTrashName(name: string): { origDir: "dir1" | "dir2"; origName: string; deletedAt: number } | null {
  if (!name.startsWith(TRASH_PREFIX)) return null;
  const rest = name.slice(TRASH_PREFIX.length);
  const p1 = rest.indexOf("/");
  if (p1 <= 0) return null;
  const dirPart = rest.slice(0, p1);
  const rest2 = rest.slice(p1 + 1);
  const p2 = rest2.indexOf("/");
  if (p2 <= 0) return null;
  const tsPart = Number(rest2.slice(0, p2));
  const origName = rest2.slice(p2 + 1) || "Restored_File";
  return {
    origDir: dirPart === "dir2" ? "dir2" : "dir1",
    origName,
    deletedAt: Number.isFinite(tsPart) ? tsPart : Date.now(),
  };
}

function appendVersionSuffix(baseName: string, n: number): string {
  const dot = baseName.lastIndexOf(".");
  if (dot > 0 && dot < baseName.length - 1 && baseName.length - dot <= 8) {
    return `${baseName.slice(0, dot)} (v${n})${baseName.slice(dot)}`;
  }
  return `${baseName} (v${n})`;
}

async function resolveUniqueUserName(
  supabase: SupabaseClient,
  dir: string,
  displayFolder: string,
  baseName: string,
): Promise<string> {
  const { data } = await supabase
    .from("vault_files")
    .select("name")
    .eq("directory", dir)
    .like("name", `${displayFolder}/%`);
  const existingSet = new Set((data || []).map((r) => String(r.name || "").toLowerCase()));
  const first = `${displayFolder}/${baseName}`;
  if (!existingSet.has(first.toLowerCase())) return first;
  for (let n = 2; n <= 99; n++) {
    const candidate = `${displayFolder}/${appendVersionSuffix(baseName, n)}`;
    if (!existingSet.has(candidate.toLowerCase())) return candidate;
  }
  return `${displayFolder}/${Date.now()}_${baseName}`;
}

async function getTotalVaultBytes(supabase: SupabaseClient): Promise<number> {
  const { data } = await supabase.from("vault_files").select("size_bytes");
  return (data || []).reduce((acc, r) => acc + (Number(r.size_bytes) || 0), 0);
}

async function isUserUploadRateLimited(supabase: SupabaseClient, ip: string): Promise<boolean> {
  const since = new Date(Date.now() - LOCKOUT_WINDOW_MS).toISOString();
  const { count } = await supabase
    .from("vault_audit_logs")
    .select("*", { count: "exact", head: true })
    .eq("ip_address", ip)
    .eq("action", "USER_PUSH_FILE")
    .gte("created_at", since);
  return (count || 0) >= MAX_USER_UPLOADS_15M;
}

// Campus-NAT-safe Hybrid Lockout: 5 fails per (IP + Name) OR 15 fails globally per IP
async function getLockoutState(
  supabase: SupabaseClient,
  ip: string,
  failAction: string,
  actorName?: string,
) {
  const since = new Date(Date.now() - LOCKOUT_WINDOW_MS).toISOString();
  const { data } = await supabase
    .from("vault_audit_logs")
    .select("actor_name, created_at")
    .eq("ip_address", ip)
    .eq("action", failAction)
    .gte("created_at", since)
    .order("created_at", { ascending: true });

  const allRows = data || [];
  const ipCount = allRows.length;
  const normName = String(actorName || "").trim().toLowerCase();
  const actorRows = normName
    ? allRows.filter((r) => String(r.actor_name || "").trim().toLowerCase() === normName)
    : [];
  const actorCount = actorRows.length;

  const lockedByGlobal = ipCount >= LOCKOUT_IP_GLOBAL_MAX;
  const lockedByActor = normName.length > 0 && actorCount >= LOCKOUT_ACTOR_MAX;
  const locked = lockedByGlobal || lockedByActor;

  let retryAfterSec = 0;
  if (lockedByGlobal && allRows.length > 0) {
    const pivotIdx = Math.max(0, allRows.length - LOCKOUT_IP_GLOBAL_MAX);
    const pivotMs = new Date(allRows[pivotIdx].created_at).getTime();
    retryAfterSec = Math.max(retryAfterSec, Math.ceil((pivotMs + LOCKOUT_WINDOW_MS - Date.now()) / 1000));
  }
  if (lockedByActor && actorRows.length > 0) {
    const pivotIdx = Math.max(0, actorRows.length - LOCKOUT_ACTOR_MAX);
    const pivotMs = new Date(actorRows[pivotIdx].created_at).getTime();
    retryAfterSec = Math.max(retryAfterSec, Math.ceil((pivotMs + LOCKOUT_WINDOW_MS - Date.now()) / 1000));
  }

  const effectiveCount = normName ? actorCount : (lockedByGlobal ? LOCKOUT_ACTOR_MAX : 0);
  const attemptsLeft = locked
    ? 0
    : normName
      ? Math.min(LOCKOUT_ACTOR_MAX - actorCount, LOCKOUT_IP_GLOBAL_MAX - ipCount)
      : Math.max(0, LOCKOUT_IP_GLOBAL_MAX - ipCount);

  return {
    locked,
    failedCount: effectiveCount,
    attemptsLeft: Math.max(0, attemptsLeft),
    retryAfterSec: Math.max(0, retryAfterSec),
  };
}

async function logEvent(
  supabase: SupabaseClient,
  req: Request,
  actor: string,
  role: string,
  action: string,
  target = "",
) {
  const ua = (req.headers.get("user-agent") || "unknown").slice(0, 180);
  await supabase.from("vault_audit_logs").insert({
    actor_name: actor.slice(0, 100),
    role,
    action,
    target: target.slice(0, 240),
    ip_address: getIp(req),
    user_agent: ua,
  });
}

type MsgPart = { type: "text"; text: string } | { type: "image_url"; image_url: { url: string } };
type GroqMsg = { role: string; content: string | MsgPart[] };

function isSafeImageUrl(url: string): boolean {
  if (url.length > 5_500_000) return false;
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=\s]+$/.test(url)) return true;
  if (/^https:\/\/[^\s]+$/.test(url)) return true;
  return false;
}

function cleanAiText(raw: string): string {
  return raw.replace(/<think>[\s\S]*?<\/think>/gi, "").trim();
}

function buildGroqMessages(body: Record<string, unknown>) {
  const raw: GroqMsg[] = [];
  let imageCount = 0;
  let totalTextChars = 0;

  if (Array.isArray(body.messages)) {
    for (const m of body.messages as Array<{ role?: string; content?: unknown }>) {
      const role = m.role === "system" || m.role === "assistant" ? m.role : "user";
      if (typeof m.content === "string") {
        const text = m.content.trim();
        if (!text) continue;
        totalTextChars += text.length;
        raw.push({ role, content: text });
      } else if (Array.isArray(m.content)) {
        const parts: MsgPart[] = [];
        for (const p of m.content as Array<Record<string, unknown>>) {
          if (p?.type === "text" && typeof p.text === "string" && p.text.trim()) {
            totalTextChars += p.text.length;
            parts.push({ type: "text", text: p.text });
          } else if (p?.type === "image_url") {
            const url = typeof (p.image_url as { url?: unknown })?.url === "string"
              ? String((p.image_url as { url: string }).url).trim()
              : "";
            if (url && isSafeImageUrl(url)) {
              imageCount++;
              if (imageCount > 3) return { error: "Maximum 3 images per request." };
              parts.push({ type: "image_url", image_url: { url } });
            }
          }
        }
        if (parts.length > 0) raw.push({ role, content: parts });
      }
    }
  } else {
    const sys = body.systemInstruction as { parts?: Array<{ text?: string }> } | string | undefined;
    const sysText = typeof sys === "string"
      ? sys
      : sys?.parts?.map((p) => p.text || "").join("\n").trim();
    if (sysText) {
      totalTextChars += sysText.length;
      raw.push({ role: "system", content: sysText });
    }

    const contents = Array.isArray(body.contents) ? body.contents : [];
    for (const turn of contents as Array<{ role?: string; parts?: Array<{ text?: string }> }>) {
      const text = (turn.parts || []).map((p) => p.text || "").join("\n").trim();
      if (!text) continue;
      totalTextChars += text.length;
      raw.push({ role: turn.role === "model" ? "assistant" : "user", content: text });
    }
  }

  if (raw.length === 0) return { error: "Prompt is empty." };
  if (raw.length > 40 || totalTextChars > 100_000) {
    return { error: "Prompt exceeds size limit (max 40 messages / 100k chars)." };
  }
  return { messages: raw, hasImages: imageCount > 0 };
}

function buildGroqPayload(
  model: string,
  messages: GroqMsg[],
  effort: "low" | "medium" | "high",
  temperature: number,
  webSearch: boolean,
): Record<string, unknown> {
  const isGptOss = model.startsWith("openai/gpt-oss");
  const isQwen = model.startsWith("qwen/");

  const payload: Record<string, unknown> = {
    model,
    messages,
    max_completion_tokens: 8192,
    temperature,
  };

  if (isGptOss) {
    payload.include_reasoning = false;
    payload.reasoning_effort = effort;
    if (webSearch) payload.tools = [{ type: "browser_search" }];
  } else if (isQwen) {
    payload.reasoning_format = "hidden";
    payload.reasoning_effort = effort === "low" ? "none" : effort;
    payload.top_p = 0.85;
  }

  return payload;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: buildHeaders(req) });
  if (req.method === "GET") return json(req, { ok: true, service: "vault-api", version: "2.4", ai: "groq-multimodal-pro" });
  if (req.method !== "POST") return json(req, { error: "Method not allowed." }, 405);

  try {
    const tokenSecret = Deno.env.get("VAULT_TOKEN_SECRET");
    if (!tokenSecret || tokenSecret.length < 16) {
      return json(req, { error: "Server misconfigured: VAULT_TOKEN_SECRET missing or too short." }, 500);
    }

    const supabase = getSupabase();
    let body: Record<string, unknown>;
    try {
      body = await req.json();
    } catch {
      return json(req, { error: "Invalid JSON body." }, 400);
    }
    const action = typeof body.action === "string" ? body.action : "";

    if (action === "ping") return json(req, { ok: true, service: "vault-api", version: "2.4", ai: "groq-multimodal-pro" });

    const ip = getIp(req);

    // 0. CHECK PERSISTENT HYBRID LOCKOUT STATUS
    if (action === "lockout_status") {
      const nameHint = typeof body.name === "string" ? body.name.trim().slice(0, 80) : "";
      const state = await getLockoutState(supabase, ip, "LOGIN_FAILED", nameHint || undefined);
      return json(req, state);
    }

    const { data: cfg, error: cfgErr } = await supabase.from("vault_settings").select("*").eq("id", 1).single();
    if (cfgErr || !cfg) return json(req, { error: "Vault settings not initialized." }, 500);

    const pwVer = await passwordVersion(cfg);

    // 1. LOGIN (Campus-NAT-safe per IP+Name lockout with global IP ceiling)
    if (action === "login") {
      const name = String(body.name || "").trim().slice(0, 80);
      const lockBefore = await getLockoutState(supabase, ip, "LOGIN_FAILED", name || undefined);
      if (lockBefore.locked) {
        return json(req, {
          error: `Too many failed attempts. Locked for ${Math.ceil(lockBefore.retryAfterSec / 60)} min.`,
          locked: true,
          attemptsLeft: 0,
          retryAfterSec: lockBefore.retryAfterSec,
        }, 429);
      }
      const ok = name.length > 0 && await verifyPassword(String(body.password || ""), String(cfg.access_hash || ""));
      if (!ok) {
        await logEvent(supabase, req, name || "Anonymous", "guest", "LOGIN_FAILED");
        const lockAfter = await getLockoutState(supabase, ip, "LOGIN_FAILED", name || undefined);
        return json(req, {
          error: lockAfter.locked
            ? `Too many failed attempts. Locked for ${Math.ceil(lockAfter.retryAfterSec / 60)} min.`
            : "Invalid Name or Access Password.",
          locked: lockAfter.locked,
          attemptsLeft: lockAfter.attemptsLeft,
          retryAfterSec: lockAfter.retryAfterSec,
        }, lockAfter.locked ? 429 : 401);
      }
      const token = await signToken({ name, role: "viewer", v: pwVer }, tokenSecret);
      await logEvent(supabase, req, name, "viewer", "LOGIN_SUCCESS");
      return json(req, {
        token,
        role: "viewer",
        dirs: { dir1: cfg.dir1_name, dir2: cfg.dir2_name },
        idleMinutes: cfg.idle_minutes,
      });
    }

    // Authenticated routes below (invalidated automatically when passwords change)
    const session = await verifyToken(req.headers.get("x-vault-token"), tokenSecret, pwVer);
    if (!session) return json(req, { error: "Session expired. Please sign in again." }, 401);

    // 2. UNLOCK MASTER EDIT MODE
    if (action === "unlock_edit") {
      const lockBefore = await getLockoutState(supabase, ip, "EDIT_UNLOCK_FAILED", session.name);
      if (lockBefore.locked) {
        return json(req, {
          error: `Too many failed attempts. Locked for ${Math.ceil(lockBefore.retryAfterSec / 60)} min.`,
          locked: true,
          attemptsLeft: 0,
          retryAfterSec: lockBefore.retryAfterSec,
        }, 429);
      }
      const ok = await verifyPassword(String(body.password || ""), String(cfg.edit_hash || ""));
      if (!ok) {
        await logEvent(supabase, req, session.name, session.role, "EDIT_UNLOCK_FAILED");
        const lockAfter = await getLockoutState(supabase, ip, "EDIT_UNLOCK_FAILED", session.name);
        return json(req, {
          error: lockAfter.locked
            ? `Too many failed attempts. Locked for ${Math.ceil(lockAfter.retryAfterSec / 60)} min.`
            : "Incorrect Master Edit Password.",
          locked: lockAfter.locked,
          attemptsLeft: lockAfter.attemptsLeft,
          retryAfterSec: lockAfter.retryAfterSec,
        }, lockAfter.locked ? 429 : 403);
      }
      const token = await signToken({ name: session.name, role: "owner", v: pwVer }, tokenSecret);
      await logEvent(supabase, req, session.name, "owner", "EDIT_UNLOCKED");
      return json(req, { token, role: "owner" });
    }

    // 3. LIST FILES (Viewers never see __trash__/ items; Owners receive them for recovery)
    if (action === "list_files") {
      const { data, error } = await supabase
        .from("vault_files")
        .select("id, directory, name, kind, mime_type, size_bytes, updated_by, updated_at")
        .order("updated_at", { ascending: false });
      if (error) return json(req, { error: "Failed to list files." }, 500);
      const rows = (data || []).filter((f) =>
        session.role === "owner" ? true : !String(f.name || "").startsWith(TRASH_PREFIX)
      );
      return json(req, { files: rows });
    }

    // 4. OPEN / DOWNLOAD FILE
    if (action === "open_file") {
      const id = parseId(body.id);
      if (!id) return json(req, { error: "Invalid file ID." }, 400);

      const { data: file } = await supabase.from("vault_files").select("*").eq("id", id).single();
      if (!file) return json(req, { error: "File not found." }, 404);
      if (String(file.name || "").startsWith(TRASH_PREFIX) && session.role !== "owner") {
        return json(req, { error: "File is in Trash." }, 404);
      }
      await logEvent(supabase, req, session.name, session.role, body.download ? "DOWNLOAD" : "VIEW", `${file.directory}/${file.name}`);

      if (file.kind === "doc") return json(req, { file });

      const mime = String(file.mime_type || "").toLowerCase().split(";")[0].trim();
      const forceDownload = Boolean(body.download) || FORCE_DOWNLOAD_MIMES.has(mime);
      const dlName = getBaseFileName(file.name, "file");
      const { data: signed, error: signErr } = await supabase.storage
        .from("vault-files")
        .createSignedUrl(file.storage_path, 120, forceDownload ? { download: dlName } : undefined);
      if (signErr) return json(req, { error: "Could not generate signed URL." }, 500);
      return json(req, { file, signedUrl: signed?.signedUrl });
    }

    // 5. RELIABLE MULTIMODAL GROQ AI CHAT (Text + Resilient Vision Fallback)
    if (action === "ai_chat") {
      if (isAiRateLimited(`ip:${ip}`, 60) || isAiRateLimited(`usr:${session.name.toLowerCase()}`, 45)) {
        return json(req, { error: "AI rate limit reached. Try again in a few minutes." }, 429);
      }
      const groqKey = Deno.env.get("GROQ_API_KEY") || "";
      if (!groqKey) return json(req, { error: "GROQ_API_KEY secret is not configured." }, 500);

      const built = buildGroqMessages(body);
      if ("error" in built) return json(req, { error: built.error }, 400);

      const temp = typeof body.temperature === "number" && body.temperature >= 0 && body.temperature <= 1.2
        ? body.temperature
        : 0.6;
      const preset = typeof body.preset === "string" ? body.preset : "smart";
      const webSearch = Boolean(body.webSearch) && !built.hasImages;
      const effort: "low" | "medium" | "high" =
        preset === "deep" ? "high" : preset === "fast" ? "low" : "medium";

      const envVision = Deno.env.get("GROQ_VISION_MODEL")?.trim();
      const envText = Deno.env.get("GROQ_TEXT_MODEL")?.trim();

      let candidates: Array<{ model: string; effort: "low" | "medium" | "high"; web: boolean }>;
      if (built.hasImages) {
        candidates = [
          ...(envVision ? [{ model: envVision, effort: "medium" as const, web: false }] : []),
          { model: "qwen/qwen3.8-27b", effort: "medium", web: false },
          { model: "qwen/qwen3.8-27b", effort: "low", web: false },
          { model: "meta-llama/llama-4-scout-17b-16e-instruct", effort: "low", web: false },
        ];
      } else if (preset === "qwen") {
        candidates = [
          { model: "qwen/qwen3.8-27b", effort: "medium", web: false },
          { model: "openai/gpt-oss-120b", effort: "medium", web: false },
          { model: "openai/gpt-oss-20b", effort: "low", web: false },
        ];
      } else if (preset === "fast") {
        candidates = [
          { model: "openai/gpt-oss-20b", effort: "low", web: webSearch },
          { model: "openai/gpt-oss-120b", effort: "low", web: false },
          { model: "qwen/qwen3.8-27b", effort: "low", web: false },
        ];
      } else {
        candidates = [
          ...(envText ? [{ model: envText, effort, web: webSearch }] : []),
          { model: "openai/gpt-oss-120b", effort, web: webSearch },
          ...(webSearch ? [{ model: "openai/gpt-oss-120b", effort, web: false }] : []),
          { model: "qwen/qwen3.8-27b", effort: "medium", web: false },
          { model: "openai/gpt-oss-20b", effort: "medium", web: false },
        ];
      }

      let lastErr = "Groq request failed";
      const t0 = Date.now();
      for (const c of candidates) {
        try {
          const payload = buildGroqPayload(c.model, built.messages, c.effort, temp, c.web);
          const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
            method: "POST",
            headers: { "Content-Type": "application/json", "Authorization": `Bearer ${groqKey}` },
            body: JSON.stringify(payload),
            signal: AbortSignal.timeout(45_000),
          });
          const data = await res.json().catch(() => ({}));
          const rawText = data?.choices?.[0]?.message?.content;
          const cleaned = typeof rawText === "string" ? cleanAiText(rawText) : "";
          if (res.ok && cleaned) {
            return json(req, {
              reply: cleaned,
              model: c.model,
              vision: built.hasImages,
              webSearchUsed: c.web,
              latencyMs: Date.now() - t0,
            });
          }
          lastErr = data?.error?.message || (res.ok ? "Model returned empty content" : `HTTP ${res.status}`);
        } catch (err) {
          lastErr = err instanceof Error ? err.message : "Groq timeout";
        }
      }
      return json(req, { error: `AI provider error: ${lastErr}` }, 502);
    }

    // 5B. SAVE WORD DOC TO MANDATORY LOGIN-NAME CLOUD FOLDER (Duplicate-safe + Server-enforced)
    if (action === "save_user_doc") {
      const { displayFolder } = getUserFolder(session.name);
      if (isReservedOwnerFolder(displayFolder, session.role)) {
        return json(req, { error: `Folder "${displayFolder}/" is reserved for Owner Master Mode.` }, 403);
      }
      const dir = body.directory === "dir1" ? "dir1" : "dir2";
      const baseName = getBaseFileName(body.name, "Untitled Document");
      const rawSub = sanitizeRelativePath(body.subFolder || "");
      const effectiveSub = rawSub.toLowerCase() === displayFolder.toLowerCase()
        ? ""
        : rawSub.toLowerCase().startsWith(`${displayFolder.toLowerCase()}/`)
          ? rawSub.slice(displayFolder.length + 1)
          : rawSub;
      const folderScope = effectiveSub ? `${displayFolder}/${effectiveSub}` : displayFolder;
      const conflictMode = body.conflictMode === "version" ? "version" : "overwrite";
      const html = typeof body.htmlContent === "string" ? body.htmlContent : "";
      const sizeBytes = enc.encode(html).length;
      if (sizeBytes > MAX_DOC_BYTES) return json(req, { error: "Document exceeds 5 MB limit." }, 400);

      const usedBytes = await getTotalVaultBytes(supabase);
      if (usedBytes + sizeBytes > MAX_VAULT_BYTES) {
        return json(req, { error: "Vault storage quota reached (920 MB cap). Contact owner to free space." }, 507);
      }

      // Check if an existing doc already lives in THIS user's folder (by ID or exact name)
      const existingId = body.id ? parseId(body.id) : null;
      let targetUpdateId: string | null = null;
      if (existingId) {
        const { data: ex } = await supabase.from("vault_files").select("id, name, kind").eq("id", existingId).single();
        if (ex && ex.kind === "doc" && String(ex.name || "").startsWith(`${displayFolder}/`)) {
          targetUpdateId = ex.id;
        }
      }

      let finalName = `${folderScope}/${baseName}`;
      if (!targetUpdateId) {
        const { data: sameName } = await supabase
          .from("vault_files")
          .select("id, kind")
          .eq("directory", dir)
          .eq("name", finalName)
          .maybeSingle();

        if (sameName && sameName.kind === "doc") {
          if (conflictMode === "overwrite") {
            targetUpdateId = sameName.id;
          } else {
            finalName = await resolveUniqueUserName(supabase, dir, folderScope, baseName);
          }
        }
      }

      const row = {
        directory: dir,
        name: finalName,
        kind: "doc",
        mime_type: "text/html",
        html_content: html,
        size_bytes: sizeBytes,
        updated_by: session.name,
        updated_at: new Date().toISOString(),
      };

      const result = targetUpdateId
        ? await supabase.from("vault_files").update(row).eq("id", targetUpdateId).select().single()
        : await supabase.from("vault_files").insert(row).select().single();

      if (result.error || !result.data) return json(req, { error: "Failed to save document to your cloud folder." }, 500);
      await logEvent(supabase, req, session.name, session.role, "USER_SAVE_DOC", `${dir}/${finalName}`);
      return json(req, { file: result.data, folder: displayFolder });
    }

    // 5C. TWO-PHASE ATOMIC USER UPLOAD — PHASE 1: PREPARE (no DB write, no old-file delete yet!)
    if (action === "prepare_user_upload") {
      if (session.role !== "owner" && await isUserUploadRateLimited(supabase, ip)) {
        return json(req, { error: "Upload rate limit reached (30 files / 15 min). Try again shortly." }, 429);
      }
      const { displayFolder, storageSlug } = getUserFolder(session.name);
      if (isReservedOwnerFolder(displayFolder, session.role)) {
        return json(req, { error: `Folder "${displayFolder}/" is reserved for Owner Master Mode.` }, 403);
      }
      const dir = body.directory === "dir1" ? "dir1" : "dir2";
      const baseName = getBaseFileName(body.name, "file");
      const safeFileName = baseName.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "_") || "file";
      const storagePath = `${dir}/${storageSlug}/${Date.now()}_${safeFileName}`;

      const sizeBytes = Number(body.sizeBytes || 0);
      if (!Number.isFinite(sizeBytes) || sizeBytes < 0 || sizeBytes > MAX_UPLOAD_BYTES) {
        return json(req, { error: "File exceeds 50 MB limit." }, 400);
      }
      const usedBytes = await getTotalVaultBytes(supabase);
      if (usedBytes + sizeBytes > MAX_VAULT_BYTES) {
        return json(req, { error: "Vault storage quota reached (920 MB cap). Contact owner to free space." }, 507);
      }

      const { data: up, error: upErr } = await supabase.storage
        .from("vault-files")
        .createSignedUploadUrl(storagePath, { upsert: true });
      if (upErr || !up?.signedUrl) return json(req, { error: "Failed to initialize cloud folder upload." }, 500);

      return json(req, { uploadUrl: up.signedUrl, storagePath, folder: displayFolder });
    }

    // 5D. TWO-PHASE ATOMIC USER UPLOAD — PHASE 2: COMMIT (runs ONLY AFTER PUT succeeded!)
    if (action === "commit_user_upload") {
      const { displayFolder, storageSlug } = getUserFolder(session.name);
      if (isReservedOwnerFolder(displayFolder, session.role)) {
        return json(req, { error: `Folder "${displayFolder}/" is reserved for Owner Master Mode.` }, 403);
      }
      const dir = body.directory === "dir1" ? "dir1" : "dir2";
      const storagePath = String(body.storagePath || "").trim();
      const expectedPrefix = `${dir}/${storageSlug}/`;
      if (!storagePath.startsWith(expectedPrefix) || storagePath.includes("..")) {
        return json(req, { error: "Invalid storage path for your login folder." }, 400);
      }

      const baseName = getBaseFileName(body.name, "file");
      const conflictMode = body.conflictMode === "version" ? "version" : "overwrite";
      const sizeBytes = Number(body.sizeBytes || 0);
      const mimeType = String(body.mimeType || "application/octet-stream").slice(0, 120);

      const overwriteId = body.overwriteOwnId ? parseId(body.overwriteOwnId) : null;
      let existingOwn: { id: string; storage_path?: string | null; name: string } | null = null;

      if (overwriteId) {
        const { data: found } = await supabase
          .from("vault_files")
          .select("id, name, kind, storage_path")
          .eq("id", overwriteId)
          .single();
        if (found && found.kind === "file" && String(found.name || "").startsWith(`${displayFolder}/`)) {
          existingOwn = found;
        }
      }

      const rawSub = sanitizeRelativePath(body.subFolder || "");
      const effectiveSub = rawSub.toLowerCase() === displayFolder.toLowerCase()
        ? ""
        : rawSub.toLowerCase().startsWith(`${displayFolder.toLowerCase()}/`)
          ? rawSub.slice(displayFolder.length + 1)
          : rawSub;
      const folderScope = effectiveSub ? `${displayFolder}/${effectiveSub}` : displayFolder;
      let finalName = `${folderScope}/${baseName}`;
      if (!existingOwn) {
        const { data: sameName } = await supabase
          .from("vault_files")
          .select("id, name, kind, storage_path")
          .eq("directory", dir)
          .eq("name", finalName)
          .maybeSingle();
        if (sameName && sameName.kind === "file") {
          if (conflictMode === "overwrite") {
            existingOwn = sameName;
          } else {
            finalName = await resolveUniqueUserName(supabase, dir, folderScope, baseName);
          }
        }
      }

      let recRes;
      if (existingOwn) {
        recRes = await supabase
          .from("vault_files")
          .update({
            directory: dir,
            name: finalName,
            mime_type: mimeType,
            size_bytes: sizeBytes,
            storage_path: storagePath,
            updated_by: session.name,
            updated_at: new Date().toISOString(),
          })
          .eq("id", existingOwn.id)
          .select()
          .single();
      } else {
        recRes = await supabase
          .from("vault_files")
          .insert({
            directory: dir,
            name: finalName,
            kind: "file",
            mime_type: mimeType,
            size_bytes: sizeBytes,
            storage_path: storagePath,
            updated_by: session.name,
          })
          .select()
          .single();
      }

      if (recRes.error || !recRes.data) {
        // Roll back newly uploaded orphan binary if DB commit failed
        await supabase.storage.from("vault-files").remove([storagePath]).catch(() => {});
        return json(req, { error: "Failed to commit file record." }, 500);
      }

      // ONLY delete the old binary AFTER the new DB row is safely committed!
      if (existingOwn?.storage_path && existingOwn.storage_path !== storagePath) {
        await supabase.storage.from("vault-files").remove([existingOwn.storage_path]).catch(() => {});
      }

      await logEvent(supabase, req, session.name, session.role, "USER_PUSH_FILE", `${dir}/${finalName}`);
      return json(req, { file: recRes.data, folder: displayFolder });
    }

    // 5E. CREATE FOLDER (Windows Explorer style — Owner anywhere; Viewer strictly inside <LoginName>/)
    if (action === "create_folder") {
      const dir = body.directory === "dir1" ? "dir1" : "dir2";
      let cleanPath = sanitizeRelativePath(body.path || body.name || "");
      if (!cleanPath) return json(req, { error: "Folder name cannot be empty." }, 400);

      if (session.role !== "owner") {
        const { displayFolder } = getUserFolder(session.name);
        if (isReservedOwnerFolder(displayFolder, session.role)) {
          return json(req, { error: `Folder "${displayFolder}/" is reserved for Owner Master Mode.` }, 403);
        }
        if (cleanPath.toLowerCase() !== displayFolder.toLowerCase() &&
            !cleanPath.toLowerCase().startsWith(`${displayFolder.toLowerCase()}/`)) {
          cleanPath = `${displayFolder}/${cleanPath}`;
        }
      }

      const markerName = `${cleanPath}/${FOLDER_MARKER_FILE}`;
      const { data: existing } = await supabase
        .from("vault_files")
        .select("*")
        .eq("directory", dir)
        .eq("name", markerName)
        .maybeSingle();
      if (existing) return json(req, { ok: true, file: existing, path: cleanPath });

      const { data: created, error: crErr } = await supabase
        .from("vault_files")
        .insert({
          directory: dir,
          name: markerName,
          kind: "doc",
          mime_type: FOLDER_MARKER_MIME,
          html_content: "",
          size_bytes: 0,
          updated_by: session.name,
          updated_at: new Date().toISOString(),
        })
        .select()
        .single();
      if (crErr || !created) return json(req, { error: "Failed to create folder." }, 500);
      await logEvent(supabase, req, session.name, session.role, "CREATE_FOLDER", `${dir}/${cleanPath}`);
      return json(req, { ok: true, file: created, path: cleanPath });
    }

    // --- OWNER-ONLY ---
    if (session.role !== "owner") return json(req, { error: "Master Edit Password required." }, 403);

    // 6. SAVE OR CREATE MASTER WORD DOC
    if (action === "save_doc") {
      const dir = body.directory === "dir2" ? "dir2" : "dir1";
      const html = typeof body.htmlContent === "string" ? body.htmlContent : "";
      const sizeBytes = enc.encode(html).length;
      if (sizeBytes > MAX_DOC_BYTES) return json(req, { error: "Document exceeds 5 MB limit." }, 400);

      const safeDocName = sanitizeRelativePath(body.name || "Untitled Document") || "Untitled Document";
      if (safeDocName.startsWith(TRASH_PREFIX)) return json(req, { error: "Reserved prefix not allowed." }, 400);

      const row = {
        directory: dir,
        name: safeDocName,
        kind: "doc",
        mime_type: "text/html",
        html_content: html,
        size_bytes: sizeBytes,
        updated_by: session.name,
        updated_at: new Date().toISOString(),
      };
      const existingId = body.id ? parseId(body.id) : null;
      if (body.id && !existingId) return json(req, { error: "Invalid document ID." }, 400);

      const result = existingId
        ? await supabase.from("vault_files").update(row).eq("id", existingId).eq("kind", "doc").select().single()
        : await supabase.from("vault_files").insert(row).select().single();
      if (result.error || !result.data) return json(req, { error: "Document not found or save failed." }, existingId ? 404 : 500);
      await logEvent(supabase, req, session.name, "owner", "SAVE_DOC", `${dir}/${row.name}`);
      return json(req, { file: result.data });
    }

    // 7A. TWO-PHASE ATOMIC MASTER UPLOAD — PHASE 1: PREPARE
    if (action === "prepare_upload") {
      const dir = body.directory === "dir2" ? "dir2" : "dir1";
      const origName = String(body.name || "file").trim().slice(0, 180) || "file";
      const safeName = origName.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "_") || "file";
      const storagePath = `${dir}/${Date.now()}_${safeName}`;
      const sizeBytes = Number(body.sizeBytes || 0);
      if (!Number.isFinite(sizeBytes) || sizeBytes < 0 || sizeBytes > MAX_UPLOAD_BYTES) {
        return json(req, { error: "File exceeds 50 MB limit." }, 400);
      }
      const usedBytes = await getTotalVaultBytes(supabase);
      if (usedBytes + sizeBytes > MAX_VAULT_BYTES) {
        return json(req, { error: "Vault storage quota reached (920 MB cap). Empty Trash to free space." }, 507);
      }

      const { data: up, error: upErr } = await supabase.storage
        .from("vault-files")
        .createSignedUploadUrl(storagePath, { upsert: true });
      if (upErr || !up?.signedUrl) return json(req, { error: "Failed to initialize upload." }, 500);
      return json(req, { uploadUrl: up.signedUrl, storagePath });
    }

    // 7B. TWO-PHASE ATOMIC MASTER UPLOAD — PHASE 2: COMMIT
    if (action === "commit_upload") {
      const dir = body.directory === "dir2" ? "dir2" : "dir1";
      const storagePath = String(body.storagePath || "").trim();
      if (!storagePath.startsWith(`${dir}/`) || storagePath.includes("..")) {
        return json(req, { error: "Invalid storage path." }, 400);
      }
      const origName = sanitizeRelativePath(body.name || "file") || "file";
      if (origName.startsWith(TRASH_PREFIX)) return json(req, { error: "Reserved prefix not allowed." }, 400);

      const sizeBytes = Number(body.sizeBytes || 0);
      const { data: rec, error: recErr } = await supabase
        .from("vault_files")
        .insert({
          directory: dir,
          name: origName,
          kind: "file",
          mime_type: String(body.mimeType || "application/octet-stream").slice(0, 120),
          size_bytes: sizeBytes,
          storage_path: storagePath,
          updated_by: session.name,
        })
        .select()
        .single();
      if (recErr || !rec) {
        await supabase.storage.from("vault-files").remove([storagePath]).catch(() => {});
        return json(req, { error: "Failed to commit uploaded file record." }, 500);
      }
      await logEvent(supabase, req, session.name, "owner", "UPLOAD_FILE", `${dir}/${origName}`);
      return json(req, { file: rec });
    }

    // 8. RENAME / MOVE
    if (action === "rename_file") {
      const id = parseId(body.id);
      const name = sanitizeRelativePath(body.name || "");
      if (!id || !name || name.startsWith(TRASH_PREFIX)) return json(req, { error: "Valid ID and name are required." }, 400);
      const { data: file, error } = await supabase
        .from("vault_files")
        .update({ name, updated_by: session.name, updated_at: new Date().toISOString() })
        .eq("id", id)
        .select()
        .single();
      if (error || !file) return json(req, { error: "File not found." }, 404);
      await logEvent(supabase, req, session.name, "owner", "RENAME", `${file.directory}/${file.name}`);
      return json(req, { file });
    }

    if (action === "move_file") {
      const id = parseId(body.id);
      if (!id) return json(req, { error: "Invalid file ID." }, 400);
      const targetDir = body.directory === "dir2" ? "dir2" : "dir1";
      const { data: file, error } = await supabase
        .from("vault_files")
        .update({ directory: targetDir, updated_by: session.name, updated_at: new Date().toISOString() })
        .eq("id", id)
        .select()
        .single();
      if (error || !file) return json(req, { error: "File not found." }, 404);
      await logEvent(supabase, req, session.name, "owner", "MOVE", `${targetDir}/${file.name}`);
      return json(req, { file });
    }

    // 8B. RENAME FOLDER (updates prefix of all nested files & subfolders atomically)
    if (action === "rename_folder") {
      const dir = body.directory === "dir2" ? "dir2" : "dir1";
      const oldPath = sanitizeRelativePath(body.oldPath || "");
      const newPath = sanitizeRelativePath(body.newPath || "");
      if (!oldPath || !newPath) return json(req, { error: "Valid oldPath and newPath are required." }, 400);
      if (oldPath === newPath) return json(req, { ok: true, count: 0 });
      if (newPath.toLowerCase().startsWith(`${oldPath.toLowerCase()}/`)) {
        return json(req, { error: "Cannot move a folder inside itself." }, 400);
      }

      const { data: items, error: fetchErr } = await supabase
        .from("vault_files")
        .select("id, name")
        .eq("directory", dir)
        .like("name", `${oldPath}/%`);
      if (fetchErr) return json(req, { error: "Failed to read folder contents." }, 500);

      const list = items || [];
      const nowIso = new Date().toISOString();
      for (const it of list) {
        const suffix = String(it.name).slice(oldPath.length);
        await supabase
          .from("vault_files")
          .update({ name: `${newPath}${suffix}`, updated_by: session.name, updated_at: nowIso })
          .eq("id", it.id);
      }
      await logEvent(supabase, req, session.name, "owner", "RENAME_FOLDER", `${dir}/${oldPath} -> ${newPath}`);
      return json(req, { ok: true, count: list.length });
    }

    // 8C. MOVE FILE OR ENTIRE FOLDER TO ANY DRIVE & DESTINATION PATH
    if (action === "move_item") {
      const targetDir = body.targetDirectory === "dir2" ? "dir2" : "dir1";
      const targetFolder = sanitizeRelativePath(body.targetFolder || "");
      const nowIso = new Date().toISOString();

      if (body.itemType === "folder") {
        const sourceDir = body.sourceDirectory === "dir2" ? "dir2" : "dir1";
        const sourcePath = sanitizeRelativePath(body.sourcePath || "");
        if (!sourcePath) return json(req, { error: "Source folder path required." }, 400);
        const folderLeaf = sourcePath.split("/").pop() || sourcePath;
        const newFolderPath = targetFolder ? `${targetFolder}/${folderLeaf}` : folderLeaf;

        if (sourceDir === targetDir && (newFolderPath === sourcePath || newFolderPath.toLowerCase().startsWith(`${sourcePath.toLowerCase()}/`))) {
          return json(req, { error: "Cannot move a folder into itself." }, 400);
        }

        const { data: items, error: fetchErr } = await supabase
          .from("vault_files")
          .select("id, name")
          .eq("directory", sourceDir)
          .like("name", `${sourcePath}/%`);
        if (fetchErr) return json(req, { error: "Failed to read folder contents." }, 500);

        const list = items || [];
        for (const it of list) {
          const suffix = String(it.name).slice(sourcePath.length);
          await supabase
            .from("vault_files")
            .update({ directory: targetDir, name: `${newFolderPath}${suffix}`, updated_by: session.name, updated_at: nowIso })
            .eq("id", it.id);
        }
        await logEvent(supabase, req, session.name, "owner", "MOVE", `${sourceDir}/${sourcePath} -> ${targetDir}/${newFolderPath}`);
        return json(req, { ok: true, count: list.length });
      }

      // Single file move
      const id = parseId(body.id);
      if (!id) return json(req, { error: "Invalid file ID." }, 400);
      const { data: file } = await supabase.from("vault_files").select("id, directory, name").eq("id", id).single();
      if (!file) return json(req, { error: "File not found." }, 404);
      const baseName = getBaseFileName(file.name, "file");
      const newName = targetFolder ? `${targetFolder}/${baseName}` : baseName;
      const { data: updated, error: upErr } = await supabase
        .from("vault_files")
        .update({ directory: targetDir, name: newName, updated_by: session.name, updated_at: nowIso })
        .eq("id", id)
        .select()
        .single();
      if (upErr || !updated) return json(req, { error: "Failed to move file." }, 500);
      await logEvent(supabase, req, session.name, "owner", "MOVE", `${targetDir}/${newName}`);
      return json(req, { ok: true, file: updated });
    }

    // 8D. SOFT-TRASH ENTIRE FOLDER (reversible!)
    if (action === "trash_folder") {
      const dir = body.directory === "dir2" ? "dir2" : "dir1";
      const folderPath = sanitizeRelativePath(body.path || "");
      if (!folderPath) return json(req, { error: "Folder path required." }, 400);

      const { data: items, error: fetchErr } = await supabase
        .from("vault_files")
        .select("id, directory, name")
        .eq("directory", dir)
        .like("name", `${folderPath}/%`);
      if (fetchErr) return json(req, { error: "Failed to read folder contents." }, 500);

      const list = items || [];
      const tsNow = Date.now();
      const nowIso = new Date().toISOString();
      for (const it of list) {
        if (String(it.name || "").startsWith(TRASH_PREFIX)) continue;
        const trashedName = `${TRASH_PREFIX}${it.directory}/${tsNow}/${it.name}`;
        await supabase
          .from("vault_files")
          .update({ name: trashedName, updated_by: session.name, updated_at: nowIso })
          .eq("id", it.id);
      }
      await logEvent(supabase, req, session.name, "owner", "TRASH", `${dir}/${folderPath}/ (${list.length} items)`);
      return json(req, { ok: true, count: list.length });
    }

    // 9A. SOFT TRASH (Default Delete — Reversible!)
    if (action === "trash_file" || (action === "delete_file" && !body.permanent)) {
      const id = parseId(body.id);
      if (!id) return json(req, { error: "Invalid file ID." }, 400);
      const { data: file } = await supabase.from("vault_files").select("*").eq("id", id).single();
      if (!file) return json(req, { error: "File not found." }, 404);
      if (String(file.name || "").startsWith(TRASH_PREFIX)) return json(req, { ok: true, file });

      const trashedName = `${TRASH_PREFIX}${file.directory}/${Date.now()}/${file.name}`;
      const { data: updated, error } = await supabase
        .from("vault_files")
        .update({ name: trashedName, updated_by: session.name, updated_at: new Date().toISOString() })
        .eq("id", id)
        .select()
        .single();
      if (error || !updated) return json(req, { error: "Failed to move file to Trash." }, 500);
      await logEvent(supabase, req, session.name, "owner", "TRASH", `${file.directory}/${file.name}`);
      return json(req, { ok: true, file: updated });
    }

    // 9B. RESTORE FROM TRASH
    if (action === "restore_file") {
      const id = parseId(body.id);
      if (!id) return json(req, { error: "Invalid file ID." }, 400);
      const { data: file } = await supabase.from("vault_files").select("*").eq("id", id).single();
      if (!file) return json(req, { error: "File not found." }, 404);
      const parsed = parseTrashName(String(file.name || ""));
      if (!parsed) return json(req, { error: "File is not in Trash." }, 400);

      const { data: restored, error } = await supabase
        .from("vault_files")
        .update({
          directory: parsed.origDir,
          name: parsed.origName,
          updated_by: session.name,
          updated_at: new Date().toISOString(),
        })
        .eq("id", id)
        .select()
        .single();
      if (error || !restored) return json(req, { error: "Failed to restore file." }, 500);
      await logEvent(supabase, req, session.name, "owner", "RESTORE", `${parsed.origDir}/${parsed.origName}`);
      return json(req, { ok: true, file: restored });
    }

    // 9C. PERMANENT PURGE (Single file or Empty Trash)
    if (action === "purge_file" || (action === "delete_file" && body.permanent)) {
      if (body.emptyAll) {
        const { data: trashed } = await supabase
          .from("vault_files")
          .select("id, storage_path")
          .like("name", `${TRASH_PREFIX}%`);
        const items = trashed || [];
        const paths = items.map((x) => x.storage_path).filter((p): p is string => Boolean(p));
        if (paths.length > 0) {
          await supabase.storage.from("vault-files").remove(paths).catch(() => {});
        }
        if (items.length > 0) {
          await supabase.from("vault_files").delete().in("id", items.map((x) => x.id));
        }
        await logEvent(supabase, req, session.name, "owner", "PURGE_TRASH", `${items.length} item(s)`);
        return json(req, { ok: true, purged: items.length });
      }

      const id = parseId(body.id);
      if (!id) return json(req, { error: "Invalid file ID." }, 400);
      const { data: file } = await supabase.from("vault_files").select("*").eq("id", id).single();
      if (!file) return json(req, { error: "File not found." }, 404);
      if (file.storage_path) {
        const { error: rmErr } = await supabase.storage.from("vault-files").remove([file.storage_path]);
        if (rmErr) return json(req, { error: "Failed to remove stored file." }, 500);
      }
      const { error: delErr } = await supabase.from("vault_files").delete().eq("id", id);
      if (delErr) return json(req, { error: "Failed to delete file record." }, 500);
      await logEvent(supabase, req, session.name, "owner", "DELETE", `${file.directory}/${file.name}`);
      return json(req, { ok: true });
    }

    // 10. AUDIT LOGS & SETTINGS
    if (action === "get_logs") {
      const { data, error } = await supabase
        .from("vault_audit_logs")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(500);
      if (error) return json(req, { error: "Failed to fetch logs." }, 500);
      return json(req, { logs: data || [] });
    }

    if (action === "update_settings") {
      const patch: Record<string, unknown> = {};
      if (typeof body.dir1Name === "string" && body.dir1Name.trim()) patch.dir1_name = body.dir1Name.trim().slice(0, 60);
      if (typeof body.dir2Name === "string" && body.dir2Name.trim()) patch.dir2_name = body.dir2Name.trim().slice(0, 60);
      if (body.idleMinutes !== undefined && body.idleMinutes !== null) {
        const mins = Number(body.idleMinutes);
        if (Number.isFinite(mins) && mins >= 0 && mins <= 1440) patch.idle_minutes = mins;
      }
      let rotatedPassword = false;
      if (typeof body.newAccessPassword === "string" && body.newAccessPassword.length > 0) {
        if (body.newAccessPassword.length < 8) return json(req, { error: "Access password must be at least 8 characters." }, 400);
        patch.access_hash = await hashPassword(body.newAccessPassword);
        rotatedPassword = true;
      }
      if (typeof body.newEditPassword === "string" && body.newEditPassword.length > 0) {
        if (body.newEditPassword.length < 8) return json(req, { error: "Master Edit password must be at least 8 characters." }, 400);
        patch.edit_hash = await hashPassword(body.newEditPassword);
        rotatedPassword = true;
      }
      if (Object.keys(patch).length > 0) {
        const { error } = await supabase.from("vault_settings").update(patch).eq("id", 1);
        if (error) return json(req, { error: "Failed to save settings." }, 500);
        await logEvent(supabase, req, session.name, "owner", "SETTINGS_UPDATED");
      }
      if (rotatedPassword) {
        const nextVer = await passwordVersion({ ...cfg, ...patch });
        const freshToken = await signToken({ name: session.name, role: "owner", v: nextVer }, tokenSecret);
        return json(req, { ok: true, token: freshToken });
      }
      return json(req, { ok: true });
    }

    return json(req, { error: "Unknown action." }, 400);
  } catch (e) {
    console.error("vault-api error:", e);
    return json(req, { error: "Internal server error." }, 500);
  }
});
