import { audit, auditAuthFailure, type AuditEntry } from "./audit";
import { authBasic, authBearer } from "./auth";
import { CloudflareClient, type CfResponse } from "./cloudflare";
import { ConfigError, isAscii, normalizeName, parseConfig, type Config, type Env, type ZoneConfig } from "./config";
import {
  checkAcme,
  checkCreate,
  checkDelete,
  canRead,
  checkNameConflict,
  checkUpdate,
  filterReadable,
  ownComment,
  unquote,
  type Decision,
  type DnsRecord,
} from "./policy";

const SOURCE = "https://github.com/andreub/cf-dns-gateway";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function envelope(status: number, message: string): Response {
  return json({ success: false, errors: [{ code: 9000 + status, message }], messages: [], result: null }, status);
}

/** Same shape as Cloudflare's own "record does not exist": hides whether an id exists but is off limits. */
function recordNotFound(): Response {
  return json({ success: false, errors: [{ code: 81044, message: "Record does not exist." }], messages: [], result: null }, 404);
}

function passthrough(r: CfResponse): Response {
  return json(r.body, r.status);
}

async function readJson(req: Request): Promise<Record<string, unknown> | null> {
  try {
    const v = await req.json();
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (req.method === "GET" && path === "/") {
      return json({ name: "cf-dns-gateway", source: SOURCE });
    }
    const isAcme = path === "/acme/present" || path === "/acme/cleanup";
    const isApi = path.startsWith("/client/v4/");
    if (!isAcme && !isApi) return envelope(404, "Not found");

    let config: Config;
    try {
      config = parseConfig(env.CONFIG);
    } catch (e) {
      const msg = e instanceof ConfigError ? e.message : "invalid configuration";
      return envelope(500, `Invalid gateway configuration: ${msg}`);
    }
    if (!env.CF_API_TOKEN) return envelope(500, "Invalid gateway configuration: CF_API_TOKEN is not set");

    try {
      if (isAcme) return await handleAcme(req, path, env, ctx, config);
      return await handleApi(req, url, path, env, ctx, config);
    } catch (e) {
      console.log(JSON.stringify({ error: e instanceof Error ? e.message : "unknown" }));
      return envelope(500, "Internal error");
    }
  },
} satisfies ExportedHandler<Env>;

// ---------------------------------------------------------------- API A

async function handleAcme(req: Request, path: string, env: Env, ctx: ExecutionContext, config: Config): Promise<Response> {
  if (req.method !== "POST") return envelope(404, "Not found");
  const server = await authBasic(req, config, env);
  if (!server) {
    auditAuthFailure(env, ctx, config, req);
    return new Response(JSON.stringify({ success: false, errors: [{ code: 9401, message: "Unauthorized" }], messages: [], result: null }), {
      status: 401,
      headers: { "Content-Type": "application/json", "WWW-Authenticate": 'Basic realm="cf-dns-gateway"' },
    });
  }
  const body = await readJson(req);
  if (!body || typeof body.fqdn !== "string" || typeof body.value !== "string") {
    return envelope(400, "Expected JSON {fqdn, value}");
  }
  if (!isAscii(body.fqdn) || !isAscii(body.value)) {
    audit(env, ctx, config, { server, allowed: false, method: "POST", type: "TXT", name: body.fqdn, content: body.value, reason: "non-ASCII characters are not allowed" });
    return envelope(403, "non-ASCII characters are not allowed");
  }
  const fqdn = normalizeName(body.fqdn);
  const value = body.value;
  const verb = path === "/acme/present" ? "present" : "cleanup";
  const method = verb === "present" ? "POST" : "DELETE";
  const zone = config.zones.find((z) => checkAcme(z, fqdn).allow);
  if (!zone) {
    audit(env, ctx, config, { server, allowed: false, method, type: "TXT", name: fqdn, content: value, reason: "ACME name not allowed" });
    return envelope(403, "ACME name not allowed");
  }
  const cf = new CloudflareClient(env.CF_API_TOKEN);
  const listed = await cf.listByName(zone.zoneId, fqdn, "TXT");
  if (!listed.body.success) return passthrough(listed);
  const matching = (listed.body.result ?? []).filter((r) => unquote(r.content) === value);

  if (verb === "present") {
    if (matching.length > 0) {
      audit(env, ctx, config, { server, allowed: true, method, type: "TXT", name: fqdn, content: value, reason: "already present" });
      return json({ success: true, errors: [], messages: [], result: matching[0] });
    }
    const created = await cf.create(zone.zoneId, {
      type: "TXT",
      name: fqdn,
      content: value,
      ttl: 60,
      comment: `${ownComment(server)} acme`,
    });
    audit(env, ctx, config, upstreamEntry({ server, method, type: "TXT", name: fqdn, content: value }, "created", created));
    return passthrough(created);
  }

  for (const r of matching) {
    const del = await cf.delete(zone.zoneId, r.id!);
    if (!del.body.success) {
      audit(env, ctx, config, upstreamEntry({ server, method, type: "TXT", name: fqdn, content: value }, "deleted", del));
      return passthrough(del);
    }
  }
  audit(env, ctx, config, { server, allowed: true, method, type: "TXT", name: fqdn, content: value, reason: matching.length ? "deleted" : "nothing to delete" });
  return json({ success: true, errors: [], messages: [], result: { deleted: matching.length } });
}

// ---------------------------------------------------------------- API B

async function handleApi(req: Request, url: URL, path: string, env: Env, ctx: ExecutionContext, config: Config): Promise<Response> {
  const server = await authBearer(req, config, env);
  if (!server) {
    auditAuthFailure(env, ctx, config, req);
    return envelope(401, "Unauthorized");
  }
  const m = path.match(/^\/client\/v4\/zones\/([^/]+)\/dns_records(?:\/([^/]+))?$/);
  if (!m) return envelope(404, "Route not found");
  const zone = config.zones.find((z) => z.zoneId === m[1]);
  if (!zone) return envelope(404, "Unknown zone");
  const id = m[2];
  const cf = new CloudflareClient(env.CF_API_TOKEN);
  const method = req.method;

  if (method === "GET" && !id) return listRecords(cf, zone, url);
  if (method === "POST" && !id) return writeCreate(req, cf, zone, server, env, ctx, config);
  if ((method === "PUT" || method === "PATCH") && id) return writeUpdate(req, method, id, cf, zone, server, env, ctx, config);
  if (method === "DELETE" && id) return writeDelete(id, cf, zone, server, env, ctx, config);
  if (method === "GET" && id) {
    const r = await cf.get(zone.zoneId, id);
    if (r.body.success && !filterReadable(zone, [r.body.result]).length) return recordNotFound();
    return passthrough(r);
  }
  return envelope(404, "Route not found");
}

const LIST_PARAMS = new Set(["name", "name.exact", "name[exact]", "type", "comment.exact", "comment[exact]"]);

function positiveInt(v: string | null, dflt: number, max: number): number {
  const n = v && /^\d+$/.test(v) ? Number(v) : 0;
  return n >= 1 ? Math.min(n, max) : dflt;
}

async function listRecords(cf: CloudflareClient, zone: ZoneConfig, url: URL): Promise<Response> {
  // Only a fixed set of filters goes upstream (content/comment substring filters would leak
  // unreadable records). We always fetch one big page, filter by policy, then paginate here.
  const q = new URLSearchParams();
  for (const [k, v] of url.searchParams) if (LIST_PARAMS.has(k)) q.append(k, v);
  q.set("page", "1");
  q.set("per_page", "5000");
  const r = await cf.list(zone.zoneId, q);
  if (!r.body.success || !Array.isArray(r.body.result)) return passthrough(r);
  const all = filterReadable(zone, r.body.result);
  const page = positiveInt(url.searchParams.get("page"), 1, 1_000_000);
  const per_page = positiveInt(url.searchParams.get("per_page"), 100, 5000);
  const result = all.slice((page - 1) * per_page, page * per_page);
  const result_info = { page, per_page, count: result.length, total_count: all.length, total_pages: Math.max(1, Math.ceil(all.length / per_page)) };
  return json({ ...r.body, result, result_info }, r.status);
}

interface Ctx {
  env: Env;
  ctx: ExecutionContext;
  config: Config;
  server: string;
}

function reject(c: Ctx, method: string, rec: Partial<DnsRecord>, d: Extract<Decision, { allow: false }>): Response {
  audit(c.env, c.ctx, c.config, {
    server: c.server,
    allowed: false,
    method,
    type: rec.type ?? "?",
    name: rec.name || "?",
    content: rec.content ?? "?",
    reason: d.reason,
  });
  return envelope(d.status, d.reason);
}

/** ALLOW only if Cloudflare really succeeded, otherwise ERROR with the upstream status. */
function upstreamEntry(base: Pick<AuditEntry, "server" | "method" | "type" | "name" | "content">, reason: string, r: CfResponse): AuditEntry {
  return r.body.success ? { ...base, allowed: true, reason } : { ...base, allowed: false, reason: "cloudflare error", upstreamStatus: r.status };
}

function allowed(c: Ctx, method: string, rec: DnsRecord, reason: string, r?: CfResponse): void {
  const base = { server: c.server, method, type: rec.type, name: normalizeName(rec.name), content: rec.content };
  audit(c.env, c.ctx, c.config, r ? upstreamEntry(base, reason, r) : { ...base, allowed: true, reason });
}

function bodyToRecord(b: Record<string, unknown>): DnsRecord {
  return {
    type: typeof b.type === "string" ? b.type : "",
    name: typeof b.name === "string" ? b.name : "",
    content: typeof b.content === "string" ? b.content : "",
    proxied: typeof b.proxied === "boolean" ? b.proxied : undefined,
    ttl: typeof b.ttl === "number" ? b.ttl : undefined,
    comment: typeof b.comment === "string" ? b.comment : undefined,
  };
}

/** What we actually send to Cloudflare. */
function outbound(zone: ZoneConfig, server: string, rec: DnsRecord): Record<string, unknown> {
  const out: Record<string, unknown> = {
    type: "CNAME",
    name: normalizeName(rec.name),
    content: normalizeName(rec.content),
    ttl: rec.ttl ?? 1,
    proxied: false,
  };
  if (zone.mode === "owned") out.comment = ownComment(server);
  else if (rec.comment) out.comment = rec.comment;
  return out;
}

async function writeCreate(req: Request, cf: CloudflareClient, zone: ZoneConfig, server: string, env: Env, ctx: ExecutionContext, config: Config): Promise<Response> {
  const c: Ctx = { env, ctx, config, server };
  const b = await readJson(req);
  if (!b) return envelope(400, "Expected a JSON object body");
  const rec = bodyToRecord(b);
  const d = checkCreate(zone, server, rec);
  if (!d.allow) return reject(c, "POST", rec, d);

  if (zone.mode === "owned") {
    const existing = await cf.listByName(zone.zoneId, normalizeName(rec.name));
    if (!existing.body.success) return passthrough(existing);
    const { decision, own } = checkNameConflict(server, existing.body.result ?? []);
    if (!decision.allow) return reject(c, "POST", rec, decision);
    if (own) {
      if (normalizeName(own.content) === normalizeName(rec.content) && own.proxied === false) {
        allowed(c, "POST", rec, "already exists");
        return json({ success: true, errors: [], messages: [], result: own });
      }
      const r = await cf.update("PUT", zone.zoneId, own.id!, outbound(zone, server, rec));
      allowed(c, "PUT", rec, "updated existing own record", r);
      return passthrough(r);
    }
  }
  const r = await cf.create(zone.zoneId, outbound(zone, server, rec));
  allowed(c, "POST", rec, "created", r);
  return passthrough(r);
}

async function writeUpdate(req: Request, method: "PUT" | "PATCH", id: string, cf: CloudflareClient, zone: ZoneConfig, server: string, env: Env, ctx: ExecutionContext, config: Config): Promise<Response> {
  const c: Ctx = { env, ctx, config, server };
  const b = await readJson(req);
  if (!b) return envelope(400, "Expected a JSON object body");
  const patch = bodyToRecord(b);
  const cur = await cf.get(zone.zoneId, id);
  if (!cur.body.success) return passthrough(cur);
  const existing = cur.body.result;
  if (!canRead(zone, existing)) return recordNotFound();
  const merged: DnsRecord = {
    type: patch.type || existing.type,
    name: patch.name || existing.name,
    content: patch.content || existing.content,
    proxied: patch.proxied ?? (method === "PATCH" ? existing.proxied : false),
    ttl: patch.ttl ?? existing.ttl,
    comment: patch.comment ?? existing.comment,
  };
  const d = checkUpdate(zone, server, existing, merged);
  if (!d.allow) return reject(c, method, merged, d);
  const r = await cf.update(method, zone.zoneId, id, outbound(zone, server, merged));
  allowed(c, method, merged, "updated", r);
  return passthrough(r);
}

async function writeDelete(id: string, cf: CloudflareClient, zone: ZoneConfig, server: string, env: Env, ctx: ExecutionContext, config: Config): Promise<Response> {
  const c: Ctx = { env, ctx, config, server };
  const cur = await cf.get(zone.zoneId, id);
  if (!cur.body.success) return passthrough(cur);
  const existing = cur.body.result;
  if (!canRead(zone, existing)) return recordNotFound();
  const d = checkDelete(zone, server, existing);
  if (!d.allow) return reject(c, "DELETE", existing, d);
  const r = await cf.delete(zone.zoneId, id);
  allowed(c, "DELETE", existing, "deleted", r);
  return passthrough(r);
}
