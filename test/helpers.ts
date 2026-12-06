import { vi } from "vitest";
import worker from "../src/index";
import type { Env } from "../src/config";

export const CONFIG = {
  servers: ["macmini", "rpi4"],
  zones: [
    {
      zoneId: "ZONE_NEW", zone: "example.org", mode: "owned",
      recordPattern: "^[a-z0-9-]+\\.i\\.example\\.org$",
      acmeNames: ["_acme-challenge.i.example.org"],
      targets: { macmini: "macmini.i.example.org", rpi4: "rpi.i.example.org" },
      reserved: ["macmini.i.example.org", "rpi.i.example.org"],
    },
    {
      zoneId: "ZONE_OLD", zone: "example.net", mode: "legacy",
      recordPattern: "^[a-z0-9-]+\\.example\\.net$",
      acmeNames: ["_acme-challenge.example.net"],
      targets: { macmini: "example.net", rpi4: "rpi.example.net" },
      reserved: ["rpi.example.net", "www.example.net"],
    },
  ],
  telegram: { chatId: "-100123", threadId: "42", prefix: "dns-gw" },
};

export const KEYS = { macmini: "key-macmini-secret", rpi4: "key-rpi4-secret" };

export function envNotifyAllowed(): Env {
  return makeEnv({ CONFIG: JSON.stringify({ ...CONFIG, telegram: { ...CONFIG.telegram, notifyAllowed: true } }) });
}

export function makeEnv(over: Partial<Env> = {}, noTelegram = false): Env {
  const env: Env = {
    CONFIG: JSON.stringify(CONFIG),
    CF_API_TOKEN: "cf-token",
    KEY_MACMINI: KEYS.macmini,
    KEY_RPI4: KEYS.rpi4,
    TELEGRAM_BOT_TOKEN: "tg-token",
    ...over,
  };
  if (noTelegram) delete env.TELEGRAM_BOT_TOKEN;
  return env;
}

export interface Rec { id: string; type: string; name: string; content: string; proxied?: boolean; ttl?: number; comment?: string }
export interface Call { method: string; url: URL; body: any }

/** In-memory fake of the Cloudflare DNS API + Telegram. */
export function mockUpstream(records: Rec[] = [], opts: { telegramStatus?: number } = {}) {
  const calls: Call[] = [];
  const telegram: any[] = [];
  let seq = 100;
  const store = new Map(records.map((r) => [r.id, { proxied: false, ttl: 1, ...r }]));
  const ok = (result: unknown, info?: object) =>
    new Response(JSON.stringify({ success: true, errors: [], messages: [], result, ...(info ? { result_info: info } : {}) }));
  const notFound = () =>
    new Response(JSON.stringify({ success: false, errors: [{ code: 81044, message: "Record does not exist." }], messages: [], result: null }), { status: 404 });

  vi.stubGlobal("fetch", async (input: any, init?: RequestInit) => {
    const req = new Request(input, init);
    const url = new URL(req.url);
    const text = await req.text();
    const body = text ? JSON.parse(text) : undefined;
    if (url.host === "api.telegram.org") {
      telegram.push({ url: url.pathname, body });
      return new Response("{}", { status: opts.telegramStatus ?? 200 });
    }
    calls.push({ method: req.method, url, body });
    const m = url.pathname.match(/\/zones\/[^/]+\/dns_records(?:\/([^/]+))?$/)!;
    const id = m[1];
    if (req.method === "GET" && !id) {
      let list = [...store.values()];
      const exact = url.searchParams.get("name.exact") ?? url.searchParams.get("name");
      if (exact) list = list.filter((r) => r.name === exact);
      const type = url.searchParams.get("type");
      if (type) list = list.filter((r) => r.type === type);
      return ok(list, { page: 1, per_page: 100, count: list.length, total_count: list.length });
    }
    if (req.method === "GET") return store.has(id!) ? ok(store.get(id!)) : notFound();
    if (req.method === "POST") {
      const r = { id: `new${seq++}`, ...body };
      store.set(r.id, r);
      return ok(r);
    }
    if (req.method === "DELETE") return store.delete(id!) ? ok({ id }) : notFound();
    if (!store.has(id!)) return notFound();
    const r = { ...(req.method === "PATCH" ? store.get(id!) : {}), ...body, id };
    store.set(id!, r);
    return ok(r);
  });
  return { calls, telegram, store, writes: () => calls.filter((c) => c.method !== "GET") };
}

export async function call(req: Request, env: Env = makeEnv()): Promise<Response> {
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => void pending.push(p), passThroughOnException() {} } as unknown as ExecutionContext;
  const res = await worker.fetch(req, env, ctx);
  await Promise.all(pending);
  return res;
}

export const bearer = (server: keyof typeof KEYS) => ({ Authorization: `Bearer ${KEYS[server]}` });
export const basic = (user: string, pass: string) => ({ Authorization: "Basic " + btoa(`${user}:${pass}`) });

export function api(method: string, path: string, server: keyof typeof KEYS | null, body?: unknown, env?: Env) {
  return call(
    new Request(`https://gw.example.org/client/v4${path}`, {
      method,
      headers: { ...(server ? bearer(server) : {}), "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
    env,
  );
}

export function acme(verb: "present" | "cleanup", fqdn: string, value: string, headers: Record<string, string>, env?: Env) {
  return call(
    new Request(`https://gw.example.org/acme/${verb}`, {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({ fqdn, value }),
    }),
    env,
  );
}
