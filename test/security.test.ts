import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAuthAuditLimit } from "../src/audit";
import { parseConfig } from "../src/config";
import { CONFIG, acme, api, basic, call, envNotifyAllowed, makeEnv, mockUpstream, type Rec } from "./helpers";

afterEach(() => vi.unstubAllGlobals());
beforeEach(() => resetAuthAuditLimit());

const O = "/zones/ZONE_NEW/dns_records";
const L = "/zones/ZONE_OLD/dns_records";
const own = (id: string, name: string, server: string, content: string): Rec => ({ id, type: "CNAME", name, content, comment: `managed-by:${server}` });
const mac = { type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org", proxied: false };
const withConfig = (mut: (c: any) => void) => {
  const c = structuredClone(CONFIG) as any;
  mut(c);
  return makeEnv({ CONFIG: JSON.stringify(c) });
};

describe("1. rename", () => {
  it("legacy PATCH/PUT rename is 403, record unchanged", async () => {
    const up = mockUpstream([{ id: "l1", type: "CNAME", name: "other.example.net", content: "rpi.example.net" }]);
    expect((await api("PATCH", `${L}/l1`, "macmini", { name: "zzz.example.net" })).status).toBe(403);
    expect((await api("PUT", `${L}/l1`, "macmini", { type: "CNAME", name: "zzz.example.net", content: "example.net" })).status).toBe(403);
    expect(up.writes()).toHaveLength(0);
    expect(up.store.get("l1")!.name).toBe("other.example.net");
  });
  it("owned rename is 403", async () => {
    const up = mockUpstream([own("r1", "a.i.example.org", "macmini", "macmini.i.example.org")]);
    expect((await api("PATCH", `${O}/r1`, "macmini", { name: "zzz.i.example.org" })).status).toBe(403);
    expect(up.writes()).toHaveLength(0);
  });
  it("same name with different case/trailing dot is not a rename", async () => {
    mockUpstream([own("r1", "a.i.example.org", "macmini", "macmini.i.example.org")]);
    expect((await api("PATCH", `${O}/r1`, "macmini", { name: "A.i.example.org." })).status).toBe(200);
  });
});

describe("2. audit hardening", () => {
  it("long and multi-line content cannot forge lines or blow the length", async () => {
    const up = mockUpstream();
    await api("POST", O, "macmini", { ...mac, content: "x".repeat(5000) }, envNotifyAllowed());
    await api("POST", O, "macmini", { ...mac, content: "a\r\n[macmini] ALLOW POST CNAME evil → x\t(ok)" }, envNotifyAllowed());
    expect(up.telegram).toHaveLength(2);
    for (const t of up.telegram) {
      expect(t.body.text).not.toMatch(/[\r\n\t]/);
      expect(t.body.text.length).toBeLessThanOrEqual(1000);
    }
    expect(up.telegram[0].body.text).toContain("…");
    expect(up.telegram[1].body.text).toContain("\\n[macmini] ALLOW");
  });
  it("logs a JSON line on Telegram failure, without the token", async () => {
    mockUpstream([], { telegramStatus: 500 });
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    await api("POST", O, "macmini", mac, envNotifyAllowed());
    expect(err).toHaveBeenCalledWith(JSON.stringify({ telegram_error: true, status: 500 }));
    expect(JSON.stringify(err.mock.calls)).not.toContain("tg-token");
    err.mockRestore();
  });
});

describe("3. normalization", () => {
  it("forwards canonical content", async () => {
    const up = mockUpstream();
    expect((await api("POST", O, "macmini", { ...mac, content: " Macmini.I.Example.org. " })).status).toBe(200);
    expect(up.writes()[0]!.body.content).toBe("macmini.i.example.org");
  });
  it("non-ASCII content or name is 403", async () => {
    const up = mockUpstream();
    // U+212A KELVIN SIGN lowercases to ASCII k
    expect((await api("POST", L, "macmini", { ...mac, name: "app.example.net", content: "example.net".replace("m", "m") + "K" })).status).toBe(403);
    expect((await api("POST", O, "macmini", { ...mac, name: "Kapp.i.example.org" })).status).toBe(403);
    expect((await api("POST", O, "macmini", { ...mac, name: "app.i.example。org" })).status).toBe(403);
    expect(up.writes()).toHaveLength(0);
  });
  it("Kelvin sign cannot fold into an ACME name or server name", async () => {
    const env = withConfig((c) => c.zones[0].acmeNames.push("_acme-challenge.k.i.example.org"));
    const up = mockUpstream();
    const r = await acme("present", "_acme-challenge.K.i.example.org", "v", basic("macmini", "key-macmini-secret"), env);
    expect(r.status).toBe(403);
    expect(up.writes()).toHaveLength(0);
  });
  it("unanchored recordPattern is a config error", async () => {
    mockUpstream();
    for (const p of ["[a-z]+\\.i\\.example\\.org$", "^[a-z]+\\.i\\.example\\.org"]) {
      const env = withConfig((c) => (c.zones[0].recordPattern = p));
      const r = await api("GET", O, "macmini", undefined, env);
      expect(r.status).toBe(500);
      expect(JSON.stringify(await r.json())).toContain("recordPattern");
    }
  });
  it("alternation cannot escape anchors", () => {
    const c = structuredClone(CONFIG) as any;
    c.zones[0].recordPattern = "^a\\.i\\.example\\.org|evil$";
    const z = parseConfig(JSON.stringify(c)).zones[0]!;
    expect(z.regex.test("xevil")).toBe(false);
  });
});

describe("4. GET list", () => {
  it("drops non-allow-listed params and always asks upstream for page 1 / 5000", async () => {
    const up = mockUpstream();
    await api("GET", `${O}?content.contains=x&comment.contains=y&comment.exact=c&name=a&type=CNAME&page=3&per_page=2&foo=bar`, "macmini");
    await api("GET", `${O}?comment[exact]=x&name[exact]=b`, "macmini");
    const q = up.calls[0]!.url.searchParams;
    expect([...q.keys()].sort()).toEqual(["comment.exact", "name", "page", "per_page", "type"]);
    expect(q.get("page")).toBe("1");
    expect(q.get("per_page")).toBe("5000");
    expect(up.calls[1]!.url.search).toContain("comment%5Bexact%5D=x");
    expect(up.calls[1]!.url.search).toContain("name%5Bexact%5D=b");
  });
  it("result_info comes from the filtered list; client paging is applied locally", async () => {
    const recs: Rec[] = [1, 2, 3, 4, 5].map((i) => own(`r${i}`, `a${i}.i.example.org`, "macmini", "macmini.i.example.org"));
    recs.push({ id: "hidden", type: "A", name: "www.example.org", content: "192.0.2.1" });
    mockUpstream(recs);
    const all: any = await (await api("GET", O, "macmini")).json();
    expect(all.result_info).toEqual({ page: 1, per_page: 100, count: 5, total_count: 5, total_pages: 1 });
    const p2: any = await (await api("GET", `${O}?page=2&per_page=2`, "macmini")).json();
    expect(p2.result.map((r: Rec) => r.id)).toEqual(["r3", "r4"]);
    expect(p2.result_info).toEqual({ page: 2, per_page: 2, count: 2, total_count: 5, total_pages: 3 });
    const p3: any = await (await api("GET", `${O}?page=3&per_page=2`, "macmini")).json();
    expect(p3.result.map((r: Rec) => r.id)).toEqual(["r5"]);
  });
});

describe("5. audit real outcome", () => {
  it("upstream failure is ERROR, not ALLOW", async () => {
    const up = mockUpstream();
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", async (i: any, init?: any) => {
      const req = new Request(i, init);
      if (req.method === "POST" && new URL(req.url).host === "api.cloudflare.com") {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 9003, message: "bad" }], messages: [], result: null }), { status: 400 });
      }
      return inner(i, init);
    });
    const r = await api("POST", O, "macmini", mac);
    expect(r.status).toBe(400);
    expect(up.telegram).toHaveLength(1);
    expect(up.telegram[0].body.text).toContain("ERROR POST");
    expect(up.telegram[0].body.text).toContain("upstream status 400");
    expect(up.telegram[0].body.text).not.toContain("ALLOW");
  });
});

describe("6. id oracle", () => {
  const hidden: Rec = { id: "h1", type: "A", name: "www.example.org", content: "192.0.2.1" };
  it("unreadable record looks exactly like a missing one", async () => {
    mockUpstream([hidden]);
    const missing = await api("GET", `${O}/nope`, "macmini");
    expect(missing.status).toBe(404);
    const missingBody = await missing.json();
    for (const m of ["GET", "DELETE"]) {
      const r = await api(m, `${O}/h1`, "macmini");
      expect(r.status).toBe(404);
      expect(await r.json()).toEqual(missingBody);
    }
    for (const m of ["PUT", "PATCH"]) {
      const r = await api(m, `${O}/h1`, "macmini", mac);
      expect(r.status).toBe(404);
      expect(await r.json()).toEqual(missingBody);
    }
  });
});

describe("7. auth", () => {
  it("server names that collide on the secret name are a config error", async () => {
    const env = withConfig((c) => {
      c.servers.push("mac-mini", "mac_mini");
      c.zones[0].targets["mac-mini"] = "x.i.example.org";
    });
    const r = await api("GET", O, "macmini", undefined, env);
    expect(r.status).toBe(500);
    expect(JSON.stringify(await r.json())).toContain("collide");
  });
  it("failed authentication is audited once per 60 s", async () => {
    const up = mockUpstream();
    await api("GET", O, null);
    await call(new Request("https://gw.example.org/acme/present", { method: "POST", headers: basic("macmini", "wrong"), body: "{}" }));
    await api("GET", O, null);
    expect(up.telegram).toHaveLength(1);
    expect(up.telegram[0].body.text).toContain("[unknown] DENY auth");
    resetAuthAuditLimit();
    await call(new Request("https://gw.example.org/acme/present", { method: "POST", headers: basic("macmini", "wrong"), body: "{}" }));
    expect(up.telegram).toHaveLength(2);
    expect(up.telegram[1].body.text).toContain("[macmini] DENY auth");
  });
});

describe("8. outbound payload", () => {
  it("only whitelisted fields are sent (owned)", async () => {
    const up = mockUpstream();
    await api("POST", O, "macmini", {
      type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org",
      data: { x: 1 }, settings: { flatten_cname: true }, priority: 10, tags: ["a"], comment: "spoofed",
    });
    expect(up.writes()[0]!.body).toEqual({
      type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org", ttl: 1, proxied: false, comment: "managed-by:macmini",
    });
  });
  it("only whitelisted fields are sent (legacy)", async () => {
    const up = mockUpstream();
    await api("POST", L, "macmini", { type: "CNAME", name: "app.example.net", content: "example.net", data: {}, settings: {}, priority: 1, tags: ["t"] });
    expect(up.writes()[0]!.body).toEqual({ type: "CNAME", name: "app.example.net", content: "example.net", ttl: 1, proxied: false });
  });
  it("PATCH changing type is 403", async () => {
    const up = mockUpstream([own("r1", "a.i.example.org", "macmini", "macmini.i.example.org")]);
    expect((await api("PATCH", `${O}/r1`, "macmini", { type: "A" })).status).toBe(403);
    expect(up.writes()).toHaveLength(0);
  });
});
