import { useEffect, useRef, useState } from 'react';
import { currentSession, signOut } from './api/console';
import type { JsonObject } from './api/http';
import { objects, optStr, str } from './api/json';
import { SafeText } from './components/SafeText';
import { Loading } from './components/States';
import { useRoute, type Route } from './router';
import { ActionDetail, ActionList } from './views/Actions';
import { ApprovalDetail, ApprovalInbox } from './views/Approvals';
import { Containment } from './views/Containment';
import { Coverage } from './views/Coverage';
import { Setup } from './views/Setup';
import { SignIn } from './views/SignIn';
import { TaskSetup } from './views/TaskSetup';
import { TaskDetail, TaskList, TaskReview } from './views/Tasks';

type SessionState =
  | { readonly state: 'checking' }
  | { readonly state: 'signed-out' }
  | { readonly state: 'signed-in'; readonly session: JsonObject };

function View({
  route,
  tenant,
  principal,
}: {
  route: Route;
  tenant: string | null;
  principal: string | null;
}) {
  switch (route.view) {
    case 'approvals':
      return <ApprovalInbox principal={principal} />;
    case 'approval':
      // Keyed by request: moving to the next request must never carry typed values or an outcome over.
      return <ApprovalDetail key={route.id} id={route.id} principal={principal} />;
    case 'actions':
      return <ActionList key={route.state ?? ''} state={route.state} />;
    case 'action':
      return <ActionDetail id={route.id} />;
    case 'tasks':
      return <TaskList />;
    case 'task':
      return <TaskDetail id={route.id} />;
    case 'task-new':
      return <TaskSetup />;
    case 'task-review':
      return <TaskReview taskId={route.id} />;
    case 'change-review':
      return <TaskReview changeId={route.id} />;
    case 'coverage':
      return <Coverage />;
    case 'containment':
      return <Containment tenant={tenant} />;
    case 'setup':
      // import.meta.env.DEV is a build-time constant, so production builds drop the draft UI.
      return import.meta.env.DEV ? <Setup /> : null;
  }
}

const NAV: [string, string][] = [
  ['#/approvals', 'Approvals'],
  ['#/actions', 'Actions'],
  ['#/tasks', 'Tasks'],
  ['#/coverage', 'Coverage'],
  ['#/containment', 'Containment'],
  // Development builds only: an untrusted local draft, never onboarding.
  ...(import.meta.env.DEV ? ([['#/setup', 'Setup (draft)']] as [string, string][]) : []),
];

export function App() {
  const route = useRoute();
  const [session, setSession] = useState<SessionState>({ state: 'checking' });
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    currentSession().then(
      (s) => {
        setSession({ state: 'signed-in', session: s });
      },
      () => {
        setSession({ state: 'signed-out' });
      },
    );
  }, []);

  // Move focus to the new view's heading for keyboard and screen-reader users.
  useEffect(() => {
    main.current?.querySelector('h1')?.focus();
  }, [route]);

  // Containment never depends on the console session or the control service.
  if (route.view === 'containment' && session.state !== 'signed-in') {
    return (
      <main ref={main} className="content">
        <p>
          <a href="#/approvals">Back to sign-in</a>
        </p>
        <Containment tenant={null} />
      </main>
    );
  }
  // The setup draft makes no backend call and needs no session (development builds only).
  if (import.meta.env.DEV && route.view === 'setup' && session.state !== 'signed-in') {
    return (
      <main ref={main} className="content">
        <p>
          <a href="#/approvals">Back to sign-in</a>
        </p>
        <Setup />
      </main>
    );
  }
  if (session.state === 'checking') return <Loading what="your session" />;
  if (session.state === 'signed-out') {
    return (
      <SignIn
        onSignedIn={(s) => {
          setSession({ state: 'signed-in', session: s });
        }}
      />
    );
  }
  const s = session.session;
  const tenant = optStr(s, 'tenant_id') ?? null;
  const current = window.location.hash;
  return (
    <div className="shell">
      <button
        type="button"
        className="skip"
        onClick={() => {
          main.current?.focus();
        }}
      >
        Skip to content
      </button>
      <header>
        <p className="brand">FuzeGate</p>
        <nav aria-label="Console">
          <ul>
            {NAV.map(([href, label]) => (
              <li key={href}>
                {/* eslint-disable-next-line no-restricted-syntax -- static in-console fragments */}
                <a href={href} aria-current={current.startsWith(href) ? 'page' : undefined}>
                  {label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <p className="who">
          <SafeText text={str(s, 'principal_id')} /> · <SafeText text={str(s, 'tenant_id')} /> ·
          MFA <SafeText text={str(s, 'mfa_assurance')} /> · roles:{' '}
          <SafeText
            text={
              objects(s, 'roles')
                .map((r) => `${str(r, 'role')}(${str(r, 'operation')})`)
                .join(', ') || 'none'
            }
          />
        </p>
        <button
          type="button"
          onClick={() => {
            void signOut().finally(() => {
              setSession({ state: 'signed-out' });
            });
          }}
        >
          Sign out
        </button>
      </header>
      <main id="main" ref={main} className="content" tabIndex={-1}>
        <View route={route} tenant={tenant} principal={optStr(s, 'principal_id') ?? null} />
      </main>
      <footer>
        <p className="note">
          The console is not an authorization boundary: every decision is checked again by the
          FuzeGate backend.
        </p>
      </footer>
    </div>
  );
}
