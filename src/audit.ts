import type { Config, Env } from "./config";
import { parseBasic } from "./auth";

export interface AuditEntry {
  server: string;
  allowed: boolean;
  method: string;
  type: string;
  name: string;
  content: string;
  reason: string;
  /** Set when the request was allowed by policy but Cloudflare failed it: logged as ERROR. */
  upstreamStatus?: number;
}

const FIELD_MAX = 200;
const MESSAGE_MAX = 1000;
const AUTH_AUDIT_INTERVAL_MS = 60_000;

/** Escapes control chars (incl. CR, LF, tab) and truncates, so a client field cannot forge lines. */
export function cleanField(v: string, max = FIELD_MAX): string {
  const s = v.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (c) => {
    if (c === "\n") return "\\n";
    if (c === "\r") return "\\r";
    if (c === "\t") return "\\t";
    return "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
  });
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

export function auditText(prefix: string | undefined, e: AuditEntry): string {
  const head = prefix ? `${cleanField(prefix)} ` : "";
  const verdict = e.allowed ? "ALLOW" : e.upstreamStatus !== undefined ? "ERROR" : "DENY";
  const reason = e.upstreamStatus !== undefined ? `${e.reason}, upstream status ${e.upstreamStatus}` : e.reason;
  const text = `${head}[${cleanField(e.server)}] ${verdict} ${cleanField(e.method)} ${cleanField(e.type)} ${cleanField(e.name)} → ${cleanField(e.content)} (${cleanField(reason)})`;
  return text.length > MESSAGE_MAX ? text.slice(0, MESSAGE_MAX - 1) + "…" : text;
}

/** Logs a JSON line and (best effort) notifies Telegram. Never throws. */
export function audit(env: Env, ctx: ExecutionContext, config: Config, e: AuditEntry): void {
  console.log(JSON.stringify({ audit: true, ...e }));
  if (e.allowed === true && config.telegram?.notifyAllowed !== true) return;
  const tg = config.telegram;
  if (!env.TELEGRAM_BOT_TOKEN || !tg) return;
  const payload: Record<string, string | number> = { chat_id: tg.chatId, text: auditText(tg.prefix, e) };
  if (tg.threadId) payload.message_thread_id = /^\d+$/.test(tg.threadId) ? Number(tg.threadId) : tg.threadId;
  const send = fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  })
    .then((res) => {
      if (!res.ok) console.error(JSON.stringify({ telegram_error: true, status: res.status }));
    })
    .catch(() => console.error(JSON.stringify({ telegram_error: true, status: 0 })));
  ctx.waitUntil(send);
}

let lastAuthAudit = 0;

/** Test hook: forget the rate-limit state. */
export function resetAuthAuditLimit(): void {
  lastAuthAudit = 0;
}

/** Audits a failed authentication, at most once per 60 s per isolate (avoids Telegram spam). */
export function auditAuthFailure(env: Env, ctx: ExecutionContext, config: Config, req: Request): void {
  const now = Date.now();
  if (lastAuthAudit !== 0 && now - lastAuthAudit < AUTH_AUDIT_INTERVAL_MS) return;
  lastAuthAudit = now;
  const user = parseBasic(req.headers.get("Authorization"))?.user;
  audit(env, ctx, config, {
    server: user ? user : "unknown",
    allowed: false,
    method: "auth",
    type: "-",
    name: new URL(req.url).pathname,
    content: "-",
    reason: "authentication failed",
  });
}
