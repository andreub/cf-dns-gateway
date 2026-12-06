import { afterEach, describe, expect, it, vi } from "vitest";
import { parseConfig } from "../src/config";
import { CONFIG } from "./helpers";
import { api, envNotifyAllowed, makeEnv, mockUpstream } from "./helpers";

afterEach(() => vi.unstubAllGlobals());
const body = { type: "CNAME", name: "app.i.example.org", content: "macmini.i.example.org" };

describe("audit", () => {
  it("ALLOW is logged to console but not sent to Telegram by default", async () => {
    const up = mockUpstream();
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body);
    expect(up.telegram).toHaveLength(0);
    expect(log.mock.calls.some((c) => String(c[0]).includes('"audit":true') && String(c[0]).includes('"allowed":true'))).toBe(true);
    log.mockRestore();
  });
  it("DENY and ERROR are sent by default", async () => {
    const up = mockUpstream();
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", { ...body, content: "rpi.i.example.org" });
    expect(up.telegram).toHaveLength(1);
    expect(up.telegram[0].body.text).toContain("DENY");
  });
  it("notifyAllowed config must be a boolean", () => {
    const bad = JSON.stringify({ ...CONFIG, telegram: { ...CONFIG.telegram, notifyAllowed: "yes" } });
    expect(() => parseConfig(bad)).toThrow(/notifyAllowed/);
    const ok = JSON.stringify({ ...CONFIG, telegram: { ...CONFIG.telegram, notifyAllowed: true } });
    expect(parseConfig(ok).telegram?.notifyAllowed).toBe(true);
  });
  it("notifies Telegram on allow and deny with notifyAllowed", async () => {
    const up = mockUpstream();
    const env = envNotifyAllowed();
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body, env);
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", { ...body, content: "rpi.i.example.org" }, env);
    expect(up.telegram).toHaveLength(2);
    expect(up.telegram[0].url).toBe("/bottg-token/sendMessage");
    expect(up.telegram[0].body).toMatchObject({ chat_id: "-100123", message_thread_id: 42 });
    expect(up.telegram[0].body.text).toBe("dns-gw [macmini] ALLOW POST CNAME app.i.example.org → macmini.i.example.org (created)");
    expect(up.telegram[1].body.text).toContain("DENY POST CNAME app.i.example.org → rpi.i.example.org");
  });
  it("request succeeds when Telegram returns 500", async () => {
    mockUpstream([], { telegramStatus: 500 });
    expect((await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body, envNotifyAllowed())).status).toBe(200);
  });
  it("request succeeds when Telegram fetch throws", async () => {
    const up = mockUpstream();
    const env = envNotifyAllowed();
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", (i: any, init?: any) => (String(i).includes("telegram") ? Promise.reject(new Error("x")) : inner(i, init)));
    expect((await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body, env)).status).toBe(200);
    expect(up.telegram).toHaveLength(0);
  });
  it("no Telegram without token", async () => {
    const up = mockUpstream();
    await api("POST", "/zones/ZONE_NEW/dns_records", "macmini", body, { ...envNotifyAllowed(), TELEGRAM_BOT_TOKEN: undefined });
    expect(up.telegram).toHaveLength(0);
  });
});
