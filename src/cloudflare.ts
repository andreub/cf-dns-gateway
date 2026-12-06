import type { DnsRecord } from "./policy";

const BASE = "https://api.cloudflare.com/client/v4";

export interface CfResponse<T = unknown> {
  status: number;
  body: {
    success: boolean;
    errors: { code: number; message: string }[];
    messages: unknown[];
    result: T;
    result_info?: Record<string, unknown>;
  };
}

export class CloudflareClient {
  constructor(private token: string) {}

  private async call<T>(method: string, path: string, body?: unknown, query?: URLSearchParams): Promise<CfResponse<T>> {
    const qs = query && [...query.keys()].length ? `?${query}` : "";
    let res: Response;
    try {
      res = await fetch(`${BASE}${path}${qs}`, {
        method,
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      return {
        status: 502,
        body: { success: false, errors: [{ code: 9502, message: "Cloudflare API unreachable" }], messages: [], result: null as T },
      };
    }
    let json: CfResponse<T>["body"];
    try {
      json = (await res.json()) as CfResponse<T>["body"];
    } catch {
      json = { success: false, errors: [{ code: 9502, message: "Invalid response from Cloudflare" }], messages: [], result: null as T };
    }
    return { status: res.status, body: json };
  }

  list(zoneId: string, query: URLSearchParams) {
    return this.call<DnsRecord[]>("GET", `/zones/${zoneId}/dns_records`, undefined, query);
  }

  listByName(zoneId: string, name: string, type?: string) {
    const q = new URLSearchParams({ "name.exact": name, per_page: "100" });
    if (type) q.set("type", type);
    return this.list(zoneId, q);
  }

  get(zoneId: string, id: string) {
    return this.call<DnsRecord>("GET", `/zones/${zoneId}/dns_records/${encodeURIComponent(id)}`);
  }

  create(zoneId: string, rec: unknown) {
    return this.call<DnsRecord>("POST", `/zones/${zoneId}/dns_records`, rec);
  }

  update(method: "PUT" | "PATCH", zoneId: string, id: string, rec: unknown) {
    return this.call<DnsRecord>(method, `/zones/${zoneId}/dns_records/${encodeURIComponent(id)}`, rec);
  }

  delete(zoneId: string, id: string) {
    return this.call<{ id: string }>("DELETE", `/zones/${zoneId}/dns_records/${encodeURIComponent(id)}`);
  }
}
