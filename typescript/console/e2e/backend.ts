import type { Page, Request, Route } from '@playwright/test';
import type { JsonObject } from '../src/api/http';
import { isObject } from '../src/api/json';
import { SESSION } from '../src/test/fixtures';

/** A scripted backend at the console's own origin; records every request the page makes. */
export interface Backend {
  readonly requests: Request[];
  readonly posts: { path: string; body: string; headers: Record<string, string> }[];
}

/** A JSON body, `{ status, body }` for another status, or 'offline' for a refused connection. */
type Answer = JsonObject | 'offline';

export async function installBackend(
  page: Page,
  routes: Record<string, Answer>,
  options: { signedIn?: boolean } = {},
): Promise<Backend> {
  const backend: Backend = { requests: [], posts: [] };
  page.on('request', (r) => backend.requests.push(r));
  const signedIn = options.signedIn ?? true;
  const handle = async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const key = `${request.method()} ${url.pathname}${url.search}`;
    if (request.method() === 'POST') {
      backend.posts.push({ path: url.pathname, body: request.postData() ?? '', headers: request.headers() });
    }
    let answer: Answer | undefined = routes[key];
    if (answer === undefined && key === 'GET /console/v1/session') {
      answer = signedIn ? SESSION : { status: 401, body: { error: 'UNAUTHENTICATED' } };
    }
    if (answer === 'offline') {
      await route.abort('connectionrefused');
      return;
    }
    const wrapped = answer !== undefined && typeof answer['status'] === 'number' && isObject(answer['body']);
    const status = answer === undefined ? 404 : wrapped ? (answer['status'] as number) : 200;
    const body = answer === undefined ? { error: 'NOT_FOUND' } : wrapped ? answer['body'] : answer;
    await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  };
  await page.route('**/console/v1/**', handle);
  await page.route('**/v1/admin/**', handle);
  return backend;
}
