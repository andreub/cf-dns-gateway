export interface ZoneConfig {
  zoneId: string;
  zone: string;
  mode: "owned" | "legacy";
  recordPattern: string;
  acmeNames: string[];
  targets: Record<string, string>;
  reserved: string[];
}

export interface TelegramConfig {
  chatId: string;
  threadId?: string;
  prefix?: string;
}

export interface Config {
  servers: string[];
  zones: ZoneConfig[];
  telegram?: TelegramConfig;
}

export interface Env {
  CONFIG: string;
  CF_API_TOKEN: string;
  TELEGRAM_BOT_TOKEN?: string;
  [key: string]: string | undefined;
}

export class ConfigError extends Error {}

const cache = new Map<string, Config>();

export function keyVarName(server: string): string {
  return "KEY_" + server.toUpperCase().replace(/[^A-Z0-9]/g, "_");
}

export function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "");
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function strList(v: unknown, what: string): string[] {
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
    throw new ConfigError(`${what} must be a list of strings`);
  }
  return v as string[];
}

export function parseConfig(raw: string | undefined): Config {
  if (!raw) throw new ConfigError("CONFIG is not set");
  const hit = cache.get(raw);
  if (hit) return hit;
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new ConfigError("CONFIG is not valid JSON");
  }
  if (!isObj(data)) throw new ConfigError("CONFIG must be an object");
  const servers = strList(data.servers, "servers").map((s) => s.toLowerCase());
  if (servers.length === 0) throw new ConfigError("servers must not be empty");
  if (!Array.isArray(data.zones) || data.zones.length === 0) {
    throw new ConfigError("zones must be a non-empty list");
  }
  const zones: ZoneConfig[] = data.zones.map((z: unknown, i: number) => {
    const at = `zones[${i}]`;
    if (!isObj(z)) throw new ConfigError(`${at} must be an object`);
    for (const f of ["zoneId", "zone", "recordPattern"] as const) {
      if (typeof z[f] !== "string" || !z[f]) throw new ConfigError(`${at}.${f} must be a string`);
    }
    if (z.mode !== "owned" && z.mode !== "legacy") {
      throw new ConfigError(`${at}.mode must be "owned" or "legacy"`);
    }
    try {
      new RegExp(z.recordPattern as string);
    } catch {
      throw new ConfigError(`${at}.recordPattern is not a valid regex`);
    }
    if (!isObj(z.targets)) throw new ConfigError(`${at}.targets must be an object`);
    const targets: Record<string, string> = {};
    for (const [k, v] of Object.entries(z.targets)) {
      if (typeof v !== "string") throw new ConfigError(`${at}.targets.${k} must be a string`);
      if (!servers.includes(k.toLowerCase())) {
        throw new ConfigError(`${at}.targets.${k} is not in servers`);
      }
      targets[k.toLowerCase()] = normalizeName(v);
    }
    return {
      zoneId: z.zoneId as string,
      zone: normalizeName(z.zone as string),
      mode: z.mode,
      recordPattern: z.recordPattern as string,
      acmeNames: strList(z.acmeNames ?? [], `${at}.acmeNames`).map(normalizeName),
      targets,
      reserved: strList(z.reserved ?? [], `${at}.reserved`).map(normalizeName),
    };
  });
  let telegram: TelegramConfig | undefined;
  if (data.telegram !== undefined) {
    const t = data.telegram;
    if (!isObj(t) || typeof t.chatId !== "string") {
      throw new ConfigError("telegram.chatId must be a string");
    }
    telegram = {
      chatId: t.chatId,
      threadId: typeof t.threadId === "string" ? t.threadId : undefined,
      prefix: typeof t.prefix === "string" ? t.prefix : undefined,
    };
  }
  const config: Config = { servers, zones, telegram };
  cache.set(raw, config);
  return config;
}
