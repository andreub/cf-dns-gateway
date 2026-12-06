import { keyVarName, type Config, type Env } from "./config";

async function sha256(s: string): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
}

/** Constant-time string comparison: hash both sides so lengths are equal. */
export async function safeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256(a), sha256(b)]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

/** Returns the server whose key matches `key`, checking every server (no early exit). */
export async function serverForKey(config: Config, env: Env, key: string): Promise<string | null> {
  let found: string | null = null;
  for (const server of config.servers) {
    const expected = env[keyVarName(server)];
    if (!expected) continue;
    if ((await safeEqual(key, expected)) && found === null) found = server;
  }
  return found;
}

export function parseBasic(header: string | null): { user: string; pass: string } | null {
  const m = header?.match(/^Basic\s+(\S+)$/i);
  if (!m) return null;
  try {
    const dec = atob(m[1]!);
    const i = dec.indexOf(":");
    if (i < 0) return null;
    return { user: dec.slice(0, i), pass: dec.slice(i + 1) };
  } catch {
    return null;
  }
}

export function parseBearer(header: string | null): string | null {
  const m = header?.match(/^Bearer\s+(\S+)$/i);
  return m ? m[1]! : null;
}

/** API A: Basic auth, username = server name, password = its key. */
export async function authBasic(req: Request, config: Config, env: Env): Promise<string | null> {
  const cred = parseBasic(req.headers.get("Authorization"));
  if (!cred) return null;
  if (!/^[\x00-\x7f]*$/.test(cred.user)) return null;
  const server = cred.user.toLowerCase();
  const expected = config.servers.includes(server) ? env[keyVarName(server)] : undefined;
  // Always do one comparison so timing does not reveal whether the user exists.
  const ok = await safeEqual(cred.pass, expected ?? "\u0000no-such-key");
  return ok && expected ? server : null;
}

/** API B: Bearer <server key>. */
export async function authBearer(req: Request, config: Config, env: Env): Promise<string | null> {
  const key = parseBearer(req.headers.get("Authorization"));
  if (!key) return null;
  return serverForKey(config, env, key);
}
