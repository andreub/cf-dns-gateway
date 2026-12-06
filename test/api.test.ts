import { afterEach, describe, expect, it, vi } from "vitest";
import { api, call, makeEnv, mockUpstream, type Rec } from "./helpers";

afterEach(() => vi.unstubAllGlobals());

const O = "/zones/ZONE_NEW/dns_records";
const L = "/zones/ZONE_OLD/dns_records";
const own = (id: string, name: string, server: string, content: string): Rec => ({ id, type: "CNAME", name, content, comment: `managed-by:${server}` });
const mac = { type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org", proxied: false, comment: "spoofed" };

describe("basics", () => {
  it("GET / gives source", async () => {
    const r = await call(new Request("https://gw.example.org/"));
    expect(await r.json()).toEqual({ name: "cf-dns-gateway", source: "https://github.com/andreub/cf-dns-gateway" });
  });
  it("invalid config -> 500 without secrets", async () => {
    const r = await api("GET", O, "macmini", undefined, makeEnv({ CONFIG: "{nope" }));
    expect(r.status).toBe(500);
    expect(JSON.stringify(await r.json())).not.toContain("key-macmini");
  });
});

describe("auth / routing", () => {
  it("401 bad or missing bearer", async () => {
    mockUpstream();
    expect((await api("GET", O, null)).status).toBe(401);
    const r = await call(new Request(`https://gw.example.org/client/v4${O}`, { headers: { Authorization: "Bearer wrong" } }));
    expect(r.status).toBe(401);
    const body: any = await r.json();
    expect(body.success).toBe(false);
    expect(body.errors[0].message).toBeTruthy();
  });
  it("404 unknown zone and route", async () => {
    mockUpstream();
    expect((await api("GET", "/zones/NOPE/dns_records", "macmini")).status).toBe(404);
    expect((await api("GET", "/zones/ZONE_NEW/other", "macmini")).status).toBe(404);
  });
});

describe("owned zone", () => {
  it("creates own CNAME with forced comment", async () => {
    const up = mockUpstream();
    const r = await api("POST", O, "macmini", mac);
    expect(r.status).toBe(200);
    const w = up.writes();
    expect(w).toHaveLength(1);
    expect(w[0]!.method).toBe("POST");
    expect(w[0]!.body).toMatchObject({ type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org", proxied: false, comment: "managed-by:macmini" });
  });
  it.each([
    ["other server's target", { ...mac, content: "rpi.i.example.org" }],
    ["reserved name", { ...mac, name: "rpi.i.example.org" }],
    ["outside pattern", { ...mac, name: "x.example.org" }],
    ["gore lookalike", { ...mac, name: "gore.example.org" }],
    ["proxied", { ...mac, proxied: true }],
    ["wrong type", { ...mac, type: "A", content: "192.0.2.1" }],
  ])("403 %s", async (_n, body) => {
    const up = mockUpstream();
    expect((await api("POST", O, "macmini", body)).status).toBe(403);
    expect(up.writes()).toHaveLength(0);
  });
  it("409 when name owned by another server", async () => {
    const up = mockUpstream([own("r1", "app.i.example.org", "rpi4", "rpi.i.example.org")]);
    const r = await api("POST", O, "macmini", mac);
    expect(r.status).toBe(409);
    expect(((await r.json()) as any).success).toBe(false);
    expect(up.writes()).toHaveLength(0);
  });
  it("409 when name has an uncommented record", async () => {
    mockUpstream([{ id: "r1", type: "A", name: "app.i.example.org", content: "192.0.2.1" }]);
    expect((await api("POST", O, "macmini", mac)).status).toBe(409);
  });
  it("create over own record: identical returns 200 without write; different updates", async () => {
    const up = mockUpstream([{ ...own("r1", "app.i.example.org", "macmini", "macmini.i.example.org"), proxied: false }]);
    expect((await api("POST", O, "macmini", mac)).status).toBe(200);
    expect(up.writes()).toHaveLength(0);
    const up2 = mockUpstream([own("r1", "app.i.example.org", "macmini", "old.i.example.org")]);
    expect((await api("POST", O, "macmini", mac)).status).toBe(200);
    expect(up2.writes().map((c) => c.method)).toEqual(["PUT"]);
  });
  it("update own OK, other's 403", async () => {
    const up = mockUpstream([own("r1", "app.i.example.org", "macmini", "macmini.i.example.org"), own("r2", "b.i.example.org", "rpi4", "rpi.i.example.org")]);
    const ok = await api("PATCH", `${O}/r1`, "macmini", { ttl: 300 });
    expect(ok.status).toBe(200);
    expect(up.writes()[0]!.body).toMatchObject({ ttl: 300, comment: "managed-by:macmini" });
    const put = await api("PUT", `${O}/r1`, "macmini", mac);
    expect(put.status).toBe(200);
    const bad = await api("PUT", `${O}/r2`, "macmini", { ...mac, name: "b.i.example.org" });
    expect(bad.status).toBe(403);
    expect((await api("PATCH", `${O}/r1`, "macmini", { content: "rpi.i.example.org" })).status).toBe(403);
  });
  it("delete own OK, other's 403, own with different content 403", async () => {
    const up = mockUpstream([
      own("r1", "a.i.example.org", "macmini", "macmini.i.example.org"),
      own("r2", "b.i.example.org", "rpi4", "rpi.i.example.org"),
      own("r3", "c.i.example.org", "macmini", "elsewhere.example.com"),
    ]);
    expect((await api("DELETE", `${O}/r1`, "macmini")).status).toBe(200);
    expect((await api("DELETE", `${O}/r2`, "macmini")).status).toBe(403);
    expect((await api("DELETE", `${O}/r3`, "macmini")).status).toBe(403);
    expect(up.writes().map((c) => c.method)).toEqual(["DELETE"]);
  });
  it("GET filters non-matching names and adjusts count", async () => {
    mockUpstream([
      own("r1", "a.i.example.org", "macmini", "macmini.i.example.org"),
      { id: "r2", type: "A", name: "www.example.org", content: "192.0.2.1" },
    ]);
    const body: any = await (await api("GET", O, "macmini")).json();
    expect(body.result.map((r: Rec) => r.id)).toEqual(["r1"]);
    expect(body.result_info.count).toBe(1);
    expect(body.success).toBe(true);
  });
  it("forwards all query params unchanged", async () => {
    const up = mockUpstream();
    await api("GET", `${O}?comment.exact=x&type=CNAME&page=2&per_page=5&name=a`, "macmini");
    await api("GET", `${O}?comment[exact]=x&foo=bar`, "macmini");
    expect(up.calls[0]!.url.searchParams.get("comment.exact")).toBe("x");
    expect(up.calls[0]!.url.searchParams.get("per_page")).toBe("5");
    expect(up.calls[1]!.url.searchParams.get("comment[exact]")).toBe("x");
    expect(up.calls[1]!.url.searchParams.get("foo")).toBe("bar");
    expect(up.calls[1]!.url.search).toContain("comment%5Bexact%5D=x");
  });
});

describe("legacy zone", () => {
  const leg = { type: "CNAME", name: "app.example.net", content: "example.net", proxied: false };
  it("create to own target OK, keeps client comment", async () => {
    const up = mockUpstream();
    expect((await api("POST", L, "macmini", { ...leg, comment: "mine" })).status).toBe(200);
    expect(up.writes()[0]!.body.comment).toBe("mine");
  });
  it("create to other target 403, apex 403, reserved 403", async () => {
    mockUpstream();
    expect((await api("POST", L, "macmini", { ...leg, content: "rpi.example.net" })).status).toBe(403);
    expect((await api("POST", L, "macmini", { ...leg, name: "example.net" })).status).toBe(403);
    expect((await api("POST", L, "macmini", { ...leg, name: "www.example.net" })).status).toBe(403);
  });
  it("update existing CNAME to own target OK", async () => {
    const up = mockUpstream([{ id: "l1", type: "CNAME", name: "app.example.net", content: "rpi.example.net" }]);
    const r = await api("PUT", `${L}/l1`, "macmini", leg);
    expect(r.status).toBe(200);
    expect(up.writes()[0]!.body.content).toBe("example.net");
  });
  it("update of non-managed CNAME 403", async () => {
    mockUpstream([{ id: "l1", type: "CNAME", name: "app.example.net", content: "elsewhere.example.com" }]);
    expect((await api("PUT", `${L}/l1`, "macmini", leg)).status).toBe(403);
  });
  it("delete 403", async () => {
    const up = mockUpstream([{ id: "l1", type: "CNAME", name: "app.example.net", content: "example.net" }]);
    expect((await api("DELETE", `${L}/l1`, "macmini")).status).toBe(403);
    expect(up.writes()).toHaveLength(0);
  });
});
