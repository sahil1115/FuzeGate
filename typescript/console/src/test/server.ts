import { vi } from 'vitest';
import type { JsonObject } from '../api/http';

export interface Call {
  readonly method: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body: string;
}

type Handler = (call: Call) => { status: number; body: JsonObject };

/** A scripted backend for component tests; records every request the console makes. */
export function mockServer(routes: Record<string, Handler | JsonObject>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const path = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const method = init?.method ?? 'GET';
      const headers = Object.fromEntries(new Headers(init?.headers).entries());
      const call: Call = { method, path, headers, body: typeof init?.body === 'string' ? init.body : '' };
      calls.push(call);
      const route = routes[`${method} ${path}`];
      const answer =
        route === undefined
          ? { status: 404, body: { error: 'NOT_FOUND' } }
          : typeof route === 'function'
            ? route(call)
            : { status: 200, body: route };
      return Promise.resolve(
        new Response(JSON.stringify(answer.body), {
          status: answer.status,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    }),
  );
  return calls;
}
