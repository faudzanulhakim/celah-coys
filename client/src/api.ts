// Klien RPC CELAH mandiri: POST {action, args} ke ./actions di server
// yang sama. Tipe diambil langsung dari server/src/actions.ts (type-only,
// tidak ada runtime server yang ikut ke bundle client).

import type { Actions } from "../../server/src/actions";
import { detectLang, STRINGS } from "./i18n";
export type { Actions };

export type ApiRequest<A, K extends keyof A> = A[K] extends {
  handler: (args: infer R) => unknown;
}
  ? R
  : never;
export type ApiResponse<A, K extends keyof A> = A[K] extends {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  handler: (...args: any[]) => Promise<infer R>;
}
  ? R
  : never;

type ApiClient = {
  [K in keyof Actions]: (args: ApiRequest<Actions, K>) => Promise<ApiResponse<Actions, K>>;
};

async function callAction(action: string, args: unknown): Promise<unknown> {
  const res = await fetch("./actions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ action, args: args ?? {} }),
  });
  const data = (await res.json().catch(() => null)) as
    | { ok: true; result: unknown }
    | { ok: false; error: string }
    | null;
  if (!res.ok || !data || data.ok !== true) {
    const message =
      data && data.ok === false
        ? data.error
        : res.status === 429
          ? STRINGS[detectLang()].tooManyScans
          : STRINGS[detectLang()].serverNoAnswer;
    throw new Error(message);
  }
  return data.result;
}

export const api = new Proxy({} as ApiClient, {
  get(_target, prop) {
    if (typeof prop !== "string") return undefined;
    return (args: unknown) => callAction(prop, args);
  },
});
