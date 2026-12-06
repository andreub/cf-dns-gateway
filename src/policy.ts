import { isAscii, normalizeName, type ZoneConfig } from "./config";

export interface DnsRecord {
  id?: string;
  type: string;
  name: string;
  content: string;
  proxied?: boolean;
  ttl?: number;
  comment?: string | null;
}

export type Decision =
  | { allow: true; reason: string }
  | { allow: false; status: 403 | 409; reason: string };

const allow = (reason: string): Decision => ({ allow: true, reason });
const deny = (reason: string, status: 403 | 409 = 403): Decision => ({ allow: false, status, reason });

export const ownComment = (server: string): string => `managed-by:${server}`;

export function normalizeContent(c: string): string {
  return normalizeName(c);
}

/** Strip exactly one pair of surrounding double quotes (Cloudflare wraps TXT content). */
export function unquote(s: string): string {
  return s.length >= 2 && s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1) : s;
}

export function matchesPattern(zone: ZoneConfig, name: string): boolean {
  return zone.regex.test(normalizeName(name));
}

export function isReserved(zone: ZoneConfig, name: string): boolean {
  return zone.reserved.includes(normalizeName(name));
}

function ownTarget(zone: ZoneConfig, server: string): string | undefined {
  return zone.targets[server];
}

/** Rules shared by create and the merged result of an update. */
function checkRecordShape(zone: ZoneConfig, server: string, rec: DnsRecord): Decision {
  if (!isAscii(rec.name ?? "") || !isAscii(rec.content ?? "")) return deny("non-ASCII characters are not allowed");
  if (rec.type?.toUpperCase() !== "CNAME") return deny("only CNAME records are allowed");
  if (rec.proxied === true) return deny("proxied must be false");
  const name = normalizeName(rec.name ?? "");
  if (!name) return deny("missing name");
  if (name === zone.zone) return deny("zone apex is not allowed");
  if (!matchesPattern(zone, name)) return deny("name does not match the allowed pattern");
  if (isReserved(zone, name)) return deny("name is reserved");
  const target = ownTarget(zone, server);
  if (!target) return deny("server has no target in this zone");
  if (normalizeContent(rec.content ?? "") !== target) return deny("content is not this server's target");
  return allow("ok");
}

export function checkCreate(zone: ZoneConfig, server: string, rec: DnsRecord): Decision {
  return checkRecordShape(zone, server, rec);
}

export function checkUpdate(
  zone: ZoneConfig,
  server: string,
  existing: DnsRecord,
  merged: DnsRecord,
): Decision {
  if (existing.type.toUpperCase() !== "CNAME") return deny("existing record is not a CNAME");
  if (zone.mode === "owned") {
    if (existing.comment !== ownComment(server)) return deny("existing record is not owned by this server");
  } else {
    if (!matchesPattern(zone, existing.name)) return deny("existing record is outside the allowed pattern");
    const known = Object.values(zone.targets);
    if (!known.includes(normalizeContent(existing.content))) {
      return deny("existing record does not point to a managed target");
    }
  }
  if (normalizeName(merged.name) !== normalizeName(existing.name)) {
    return deny("renaming records is not allowed (delete and create instead)");
  }
  return checkRecordShape(zone, server, merged);
}

export function checkDelete(zone: ZoneConfig, server: string, existing: DnsRecord): Decision {
  if (zone.mode === "legacy") return deny("delete is not allowed in legacy zones");
  if (existing.type.toUpperCase() !== "CNAME") return deny("existing record is not a CNAME");
  if (existing.comment !== ownComment(server)) return deny("existing record is not owned by this server");
  if (normalizeContent(existing.content) !== ownTarget(zone, server)) {
    return deny("existing record does not point to this server's target");
  }
  return allow("ok");
}

/** Owned zones: another server (or anyone) already uses this name. */
export function checkNameConflict(
  server: string,
  sameName: DnsRecord[],
): { decision: Decision; own?: DnsRecord } {
  const foreign = sameName.find((r) => r.comment !== ownComment(server));
  if (foreign) return { decision: deny("name is owned by another server", 409) };
  const own = sameName.find((r) => r.type.toUpperCase() === "CNAME" && r.comment === ownComment(server));
  return { decision: allow("ok"), own };
}

export function canRead(zone: ZoneConfig, rec: Pick<DnsRecord, "name">): boolean {
  return matchesPattern(zone, rec.name);
}

export function filterReadable<T extends Pick<DnsRecord, "name">>(zone: ZoneConfig, recs: T[]): T[] {
  return recs.filter((r) => canRead(zone, r));
}

export function checkAcme(zone: ZoneConfig, fqdn: string): Decision {
  return zone.acmeNames.includes(normalizeName(fqdn)) ? allow("ok") : deny("ACME name not allowed");
}
