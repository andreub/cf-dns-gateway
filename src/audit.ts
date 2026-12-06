import type { Config, Env } from "./config";

export interface AuditEntry {
  server: string;
  allowed: boolean;
  method: string;
  type: string;
  name: string;
  content: string;
  reason: string;
}

export function auditText(prefix: string | undefined, e: AuditEntry): string {
  const head = prefix ? `${prefix} ` : "";
  return `${head}[${e.server}] ${e.allowed ? "ALLOW" : "DENY"} ${e.method} ${e.type} ${e.name} → ${e.content} (${e.reason})`;
}

/** Logs a JSON line and (best effort) notifies Telegram. Never throws. */
export function audit(env: Env, ctx: ExecutionContext, config: Config, e: AuditEntry): void {
  console.log(JSON.stringify({ audit: true, ...e }));
  const tg = config.telegram;
  if (!env.TELEGRAM_BOT_TOKEN || !tg) return;
  const payload: Record<string, string | number> = { chat_id: tg.chatId, text: auditText(tg.prefix, e) };
  if (tg.threadId) payload.message_thread_id = /^\d+$/.test(tg.threadId) ? Number(tg.threadId) : tg.threadId;
  const send = fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  })
    .then(() => undefined)
    .catch(() => undefined);
  ctx.waitUntil(send);
}
