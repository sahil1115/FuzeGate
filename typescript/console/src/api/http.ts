/**
 * The console's only way to reach a backend. Requests go to this origin only (relative paths),
 * never follow redirects, are never cached, and carry the session cookie the browser holds. The
 * CSRF token lives in this module's memory only: never in storage, never in the URL.
 */

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

/** A refusal or failure, with the server's stable code when it gave one. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super(code);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

const TIMEOUT_MS = 15_000;
const PATH = /^\/(console\/v1|v1\/admin)(\/[A-Za-z0-9._~:-]+)*(\?[A-Za-z0-9=&_.-]*)?$/;

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function hasCsrfToken(): boolean {
  return csrfToken !== null;
}

function requirePath(path: string): string {
  const segments = (path.split('?')[0] ?? '').split('/');
  if (!PATH.test(path) || segments.some((s) => s === '.' || s === '..')) {
    throw new ApiError(0, 'INVALID_PATH');
  }
  return path;
}

async function parse(response: Response): Promise<JsonObject> {
  const type = response.headers.get('Content-Type') ?? '';
  let body: Json = null;
  if (type.startsWith('application/json')) {
    try {
      body = (await response.json()) as Json;
    } catch {
      body = null;
    }
  }
  if (!response.ok) {
    let code = `HTTP_${response.status}`;
    if (body !== null && typeof body === 'object' && !Array.isArray(body)) {
      const named = body['error'] ?? body['code'];
      if (typeof named === 'string' && /^[A-Z][A-Z0-9_]{1,63}$/.test(named)) {
        code = named;
      }
    }
    throw new ApiError(response.status, code);
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(response.status, 'MALFORMED_RESPONSE');
  }
  return body;
}

async function send(path: string, init: RequestInit): Promise<JsonObject> {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch(requirePath(path), {
      ...init,
      mode: 'same-origin',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
    });
  } catch (e) {
    if (e instanceof ApiError) {
      throw e;
    }
    throw new ApiError(0, 'UNREACHABLE');
  } finally {
    clearTimeout(timer);
  }
  return parse(response);
}

/** A read through the console session. */
export function getJson(path: string): Promise<JsonObject> {
  return send(path, { method: 'GET', headers: { Accept: 'application/json' } });
}

/** A state-changing request through the console session (CSRF token attached). */
export function postJson(path: string, body: JsonObject | null): Promise<JsonObject> {
  if (csrfToken === null) {
    return Promise.reject(new ApiError(401, 'UNAUTHENTICATED'));
  }
  return send(path, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-FuzeGate-CSRF': csrfToken,
    },
    body: body === null ? '' : JSON.stringify(body),
  });
}

/** A request authenticated by a bearer token the human supplied for exactly this request. */
export function bearerRequest(
  method: 'GET' | 'POST',
  path: string,
  token: string,
  body: string,
): Promise<JsonObject> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    Authorization: `Bearer ${token}`,
  };
  if (method === 'POST') {
    headers['Content-Type'] = 'application/json';
  }
  return send(path, method === 'POST' ? { method, headers, body } : { method, headers });
}
