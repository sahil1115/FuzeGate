import { getJson, postJson, setCsrfToken, type JsonObject } from './http';
import { str } from './json';

/**
 * Typed calls to the control service's console gateway. Every call is authorized by the Java
 * backend; nothing the console sends can widen what the server allows.
 */

const BASE = '/console/v1';

function segment(id: string): string {
  if (!/^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/.test(id)) {
    throw new Error('INVALID_ID');
  }
  return id;
}

/** Starts a session from a token issued by the identity provider; the token is not kept. */
export async function signIn(idToken: string): Promise<JsonObject> {
  const response = await fetch(`${BASE}/session`, {
    method: 'POST',
    mode: 'same-origin',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    headers: { Authorization: `Bearer ${idToken}`, Accept: 'application/json' },
  });
  const body = (await response.json().catch(() => null)) as JsonObject | null;
  if (!response.ok || body === null) {
    const code = body !== null && typeof body['error'] === 'string' ? body['error'] : 'UNAUTHENTICATED';
    throw new Error(code);
  }
  setCsrfToken(str(body, 'csrf_token'));
  return body;
}

export async function currentSession(): Promise<JsonObject> {
  const body = await getJson(`${BASE}/session`);
  setCsrfToken(str(body, 'csrf_token'));
  return body;
}

export async function signOut(): Promise<void> {
  try {
    await postJson(`${BASE}/session/logout`, null);
  } finally {
    setCsrfToken(null);
  }
}

export const consoleApi = {
  approvals: () => getJson(`${BASE}/approvals`),
  approval: (id: string) => getJson(`${BASE}/approvals/${segment(id)}`),
  /**
   * A decision names only APPROVE or DENY, the digest of the trusted preview the server sent, and
   * the typed confirmation. It never carries preview content.
   */
  decide: (
    id: string,
    decision: 'APPROVE' | 'DENY',
    previewDigest: string,
    confirmation: Record<string, string>,
  ) =>
    postJson(`${BASE}/approvals/${segment(id)}/decision`, {
      decision,
      preview_digest: previewDigest,
      confirmation,
    }),
  actions: (state?: string) =>
    getJson(state === undefined ? `${BASE}/actions` : `${BASE}/actions?state=${segment(state)}`),
  action: (id: string) => getJson(`${BASE}/actions/${segment(id)}`),
  coverage: () => getJson(`${BASE}/coverage`),
  /** The session tenant's containment: one observation, tenant containment only, never authority. */
  tenantContainment: () => getJson(`${BASE}/tenant-containment`),
  tasks: () => getJson(`${BASE}/tasks`),
  task: (id: string) => getJson(`${BASE}/tasks/${segment(id)}`),
  templates: () => getJson(`${BASE}/task-templates`),
  impact: (taskId: string) => getJson(`${BASE}/tasks/${segment(taskId)}/impact`),
  reviewActivation: (
    taskId: string,
    decision: 'APPROVE' | 'DENY',
    impactDigest: string,
    confirmation: Record<string, string>,
  ) =>
    postJson(`${BASE}/tasks/${segment(taskId)}/activation-review`, {
      decision,
      impact_digest: impactDigest,
      confirmation,
    }),
  lifecycle: (taskId: string, to: 'PAUSED' | 'COMPLETED' | 'REVOKED', reason: string) =>
    postJson(`${BASE}/tasks/${segment(taskId)}/lifecycle`, { to_state: to, reason }),
  change: (changeId: string) => getJson(`${BASE}/task-changes/${segment(changeId)}`),
  reviewChange: (
    changeId: string,
    decision: 'APPROVE' | 'DENY',
    impactDigest: string,
    confirmation: Record<string, string>,
  ) =>
    postJson(`${BASE}/task-changes/${segment(changeId)}/review`, {
      decision,
      impact_digest: impactDigest,
      confirmation,
    }),
  publish: (changeId: string) => postJson(`${BASE}/task-changes/${segment(changeId)}/publication`, null),
  draft: (draft: JsonObject) => postJson(`${BASE}/task-drafts`, { draft }),
};
