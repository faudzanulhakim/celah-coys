// Standalone CELAH RPC client: POST {action, args} to ./actions on the
// same server. Types come straight from server/src/actions.ts (type-only,
// no server runtime enters the client bundle). Action errors arrive as
// bilingual LocalizedText and are resolved here by the active language.

import type { Actions } from "../../server/src/actions";
import { detectLang, STRINGS } from "./i18n";
import { pickText, type LocalizedText } from "./lang";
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
    | { ok: false; error: LocalizedText | string | null }
    | null;
  if (!res.ok || !data || data.ok !== true) {
    const lang = detectLang();
    const message =
      (data && data.ok === false ? pickText(data.error, lang) : "") ||
      (res.status === 429 ? STRINGS[lang].tooManyScans : STRINGS[lang].serverNoAnswer);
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
