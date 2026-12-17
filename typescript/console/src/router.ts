import { useEffect, useState } from 'react';

/** Console routes, from the URL fragment only. Unknown fragments show the inbox. */
export type Route =
  | { readonly view: 'approvals' }
  | { readonly view: 'approval'; readonly id: string }
  | { readonly view: 'actions'; readonly state?: string }
  | { readonly view: 'action'; readonly id: string }
  | { readonly view: 'tasks' }
  | { readonly view: 'task'; readonly id: string }
  | { readonly view: 'task-new' }
  | { readonly view: 'task-review'; readonly id: string }
  | { readonly view: 'change-review'; readonly id: string }
  | { readonly view: 'coverage' }
  | { readonly view: 'containment' }
  /** ENV-LOCAL setup-draft preview: development builds only (`import.meta.env.DEV`). */
  | { readonly view: 'setup' };


const ID = '([A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?)';
const PATTERNS: [RegExp, (id: string) => Route][] = [
  [new RegExp(`^#/approvals/${ID}$`), (id) => ({ view: 'approval', id })],
  [new RegExp(`^#/actions/${ID}$`), (id) => ({ view: 'action', id })],
  [new RegExp(`^#/tasks/${ID}/review$`), (id) => ({ view: 'task-review', id })],
  [new RegExp(`^#/task-changes/${ID}/review$`), (id) => ({ view: 'change-review', id })],
  [new RegExp(`^#/tasks/${ID}$`), (id) => (id === 'new' ? { view: 'task-new' } : { view: 'task', id })],
];

export function parseRoute(hash: string): Route {
  switch (hash) {
    case '#/actions':
      return { view: 'actions' };
    case '#/tasks':
      return { view: 'tasks' };
    case '#/coverage':
      return { view: 'coverage' };
    case '#/containment':
      return { view: 'containment' };
    case '#/setup':
      if (import.meta.env.DEV) return { view: 'setup' };
      break;
    default:
      break;
  }
  // A state filter on the action list; the server re-validates the state against its own set.
  const filtered = /^#\/actions\?state=([A-Z_]{1,40})$/.exec(hash);
  if (filtered?.[1] !== undefined) {
    return { view: 'actions', state: filtered[1] };
  }
  for (const [pattern, make] of PATTERNS) {
    const m = pattern.exec(hash);
    if (m?.[1] !== undefined) {
      return make(m[1]);
    }
  }
  return { view: 'approvals' };
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onChange = () => {
      setRoute(parseRoute(window.location.hash));
    };
    window.addEventListener('hashchange', onChange);
    return () => {
      window.removeEventListener('hashchange', onChange);
    };
  }, []);
  return route;
}

export function go(hash: string): void {
  window.location.hash = hash;
}
