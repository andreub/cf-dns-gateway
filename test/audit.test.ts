import { afterEach, describe, expect, it, vi } from "vitest";
import { api, makeEnv, mockUpstream } from "./helpers";

afterEach(() => vi.unstubAllGlobals());
const body = { type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org" };

describe("audit", () => {
  it("notifies Telegram on allow and deny", async () => {
    const up = mockUpstream();
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body);
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", { ...body, content: "rpi.i.example.org" });
    expect(up.telegram).toHaveLength(2);
    expect(up.telegram[0].url).toBe("/bottg-token/sendMessage");
    expect(up.telegram[0].body).toMatchObject({ chat_id: "-100123", message_thread_id: 42 });
    expect(up.telegram[0].body.text).toBe("dns-gw [macmini] ALLOW POST CNAME app.i.example.org → macmini.i.example.org (created)");
    expect(up.telegram[1].body.text).toContain("DENY POST CNAME app.i.example.org → rpi.i.example.org");
  });
  it("request succeeds when Telegram returns 500", async () => {
    mockUpstream([], { telegramStatus: 500 });
    expect((await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body)).status).toBe(200);
  });
  it("request succeeds when Telegram fetch throws", async () => {
    const up = mockUpstream();
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", (i: any, init?: any) => (String(i).includes("telegram") ? Promise.reject(new Error("x")) : inner(i, init)));
    expect((await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body)).status).toBe(200);
    expect(up.telegram).toHaveLength(0);
  });
  it("no Telegram without token", async () => {
    const up = mockUpstream();
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body, makeEnv({}, true));
    expect(up.telegram).toHaveLength(0);
  });
});
