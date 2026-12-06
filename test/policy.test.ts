import { describe, expect, it } from "vitest";
import { parseConfig } from "../src/config";
import { checkCreate, checkDelete, checkNameConflict, checkUpdate, filterReadable, unquote } from "../src/policy";
import { CONFIG } from "./helpers";

const cfg = parseConfig(JSON.stringify(CONFIG));
const owned = cfg.zones[0]!;
const legacy = cfg.zones[1]!;
const cname = (name: string, content: string, extra = {}) => ({ type: "CNAME", name, content, proxied: false, ...extra });

describe("owned policy", () => {
  it("allows own target", () => expect(checkCreate(owned, "macmini", cname("a.i.example.org", "macmini.i.example.org")).allow).toBe(true));
  it("rejects other target, reserved, outside pattern, proxied, non-CNAME", () => {
    expect(checkCreate(owned, "macmini", cname("a.i.example.org", "rpi.i.example.org")).allow).toBe(false);
    expect(checkCreate(owned, "macmini", cname("rpi.i.example.org", "macmini.i.example.org")).allow).toBe(false);
    expect(checkCreate(owned, "macmini", cname("x.example.org", "macmini.i.example.org")).allow).toBe(false);
    expect(checkCreate(owned, "macmini", cname("gore.example.org", "macmini.i.example.org")).allow).toBe(false);
    expect(checkCreate(owned, "macmini", cname("a.i.example.org", "macmini.i.example.org", { proxied: true })).allow).toBe(false);
    expect(checkCreate(owned, "macmini", { type: "A", name: "a.i.example.org", content: "192.0.2.1" }).allow).toBe(false);
  });
  it("normalizes case and trailing dot", () =>
    expect(checkCreate(owned, "macmini", cname("A.I.Example.org.", "Macmini.i.example.org.")).allow).toBe(true));
  it("conflict detection", () => {
    expect(checkNameConflict("macmini", [{ type: "CNAME", name: "a", content: "x", comment: "managed-by:rpi4" }]).decision.allow).toBe(false);
    expect(checkNameConflict("macmini", [{ type: "A", name: "a", content: "x" }]).decision.allow).toBe(false);
    const r = checkNameConflict("macmini", [{ type: "CNAME", name: "a", content: "x", comment: "managed-by:macmini" }]);
    expect(r.decision.allow && r.own).toBeTruthy();
  });
  it("update/delete require ownership", () => {
    const mine = { type: "CNAME", name: "a.i.example.org", content: "macmini.i.example.org", comment: "managed-by:macmini" };
    expect(checkUpdate(owned, "macmini", mine, mine).allow).toBe(true);
    expect(checkUpdate(owned, "rpi4", mine, { ...mine, content: "rpi.i.example.org" }).allow).toBe(false);
    expect(checkDelete(owned, "macmini", mine).allow).toBe(true);
    expect(checkDelete(owned, "rpi4", mine).allow).toBe(false);
    expect(checkDelete(owned, "macmini", { ...mine, content: "other.example.com" }).allow).toBe(false);
  });
  it("filters reads by pattern", () => {
    const out = filterReadable(owned, [{ name: "a.i.example.org" }, { name: "x.example.org" }, { name: "A.I.example.org." }]);
    expect(out).toHaveLength(2);
  });
});

describe("legacy policy", () => {
  it("create rules", () => {
    expect(checkCreate(legacy, "rpi4", cname("a.example.net", "rpi.example.net")).allow).toBe(true);
    expect(checkCreate(legacy, "rpi4", cname("a.example.net", "example.net")).allow).toBe(false);
    expect(checkCreate(legacy, "macmini", cname("example.net", "example.net")).allow).toBe(false);
    expect(checkCreate(legacy, "macmini", cname("www.example.net", "example.net")).allow).toBe(false);
  });
  it("update and delete", () => {
    const ex = { type: "CNAME", name: "a.example.net", content: "example.net" };
    expect(checkUpdate(legacy, "rpi4", ex, { ...ex, content: "rpi.example.net" }).allow).toBe(true);
    expect(checkUpdate(legacy, "rpi4", { ...ex, content: "elsewhere.example.com" }, { ...ex, content: "rpi.example.net" }).allow).toBe(false);
    expect(checkDelete(legacy, "macmini", ex).allow).toBe(false);
  });
});

it("unquote strips one pair", () => {
  expect(unquote('"abc"')).toBe("abc");
  expect(unquote('""abc""')).toBe('"abc"');
  expect(unquote("abc")).toBe("abc");
});
