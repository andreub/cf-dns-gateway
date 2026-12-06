import { afterEach, describe, expect, it, vi } from "vitest";
import { acme, basic, call, KEYS, mockUpstream } from "./helpers";

afterEach(() => vi.unstubAllGlobals());
const N = "_acme-challenge.i.example.org";
const auth = basic("macmini", KEYS.macmini);

describe("acme", () => {
  it("present creates TXT and is idempotent", async () => {
    const up = mockUpstream();
    const r = await acme("present", `${N}.`, "tok1", auth);
    expect(r.status).toBe(200);
    expect(up.writes()).toHaveLength(1);
    expect(up.writes()[0]!.body).toEqual({ type: "TXT", name: N, content: "tok1", ttl: 60, comment: "managed-by:macmini acme" });
    // Cloudflare returns TXT content quoted
    for (const rec of up.store.values()) rec.content = `"${rec.content}"`;
    expect((await acme("present", `${N}.`, "tok1", auth)).status).toBe(200);
    expect(up.writes()).toHaveLength(1);
  });
  it("present of another name 403", async () => {
    const up = mockUpstream();
    expect((await acme("present", "_acme-challenge.example.org.", "t", auth)).status).toBe(403);
    expect(up.calls).toHaveLength(0);
  });
  it("cleanup deletes only matching value, incl. quoted", async () => {
    const up = mockUpstream([
      { id: "t1", type: "TXT", name: N, content: '"tok1"' },
      { id: "t2", type: "TXT", name: N, content: "tok2" },
      { id: "t3", type: "TXT", name: N, content: "tok1" },
    ]);
    expect((await acme("cleanup", `${N}.`, "tok1", auth)).status).toBe(200);
    expect([...up.store.keys()]).toEqual(["t2"]);
    expect((await acme("cleanup", `${N}.`, "missing", auth)).status).toBe(200);
  });
  it("401 on wrong basic auth, wrong user, bearer", async () => {
    const up = mockUpstream();
    expect((await acme("present", N, "t", basic("macmini", "wrong"))).status).toBe(401);
    expect((await acme("present", N, "t", basic("nobody", KEYS.macmini))).status).toBe(401);
    expect((await acme("present", N, "t", { Authorization: `Bearer ${KEYS.macmini}` })).status).toBe(401);
    expect((await acme("present", N, "t", {})).status).toBe(401);
    expect(up.calls).toHaveLength(0);
  });
  it("401 on wrong bearer for client API", async () => {
    mockUpstream();
    const r = await call(new Request("https://gw.example.org/client/v4/zones/ZONE_NEW/dns_records", { headers: { Authorization: "Bearer nope" } }));
    expect(r.status).toBe(401);
  });
  it("unknown zone 404", async () => {
    mockUpstream();
    const r = await call(new Request("https://gw.example.org/client/v4/zones/UNKNOWN/dns_records", { headers: { Authorization: `Bearer ${KEYS.macmini}` } }));
    expect(r.status).toBe(404);
  });
});
