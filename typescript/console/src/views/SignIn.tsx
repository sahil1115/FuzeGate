import { useState } from 'react';
import { signIn } from '../api/console';
import type { JsonObject } from '../api/http';
import { ErrorState } from '../components/States';

/**
 * Starts a console session from an identity token issued by the configured identity provider.
 * The token is sent once, in a header, and dropped from memory; the session afterwards is an
 * HttpOnly cookie the page cannot read. A production redirect sign-in is not configured yet
 * (enterprise IdP with MFA: H-6, blocked).
 */
export function SignIn({ onSignedIn }: { onSignedIn: (session: JsonObject) => void }) {
  const [token, setToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <main className="signin">
      <h1>FuzeGate console</h1>
      <p>Sign in to review exact-action approvals, tasks and incidents.</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (token === '' || busy) return;
          setBusy(true);
          setError(null);
          const used = token;
          setToken('');
          signIn(used).then(
            (session) => {
              setBusy(false);
              onSignedIn(session);
            },
            (err: unknown) => {
              setBusy(false);
              setError(err);
            },
          );
        }}
      >
        <label htmlFor="id-token">Identity token from your identity provider</label>
        <input
          id="id-token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(e) => {
            setToken(e.target.value);
          }}
        />
        <button type="submit" disabled={token === '' || busy}>
          Sign in
        </button>
      </form>
      <p className="note">
        Development only: the local identity provider simulates MFA. Enterprise sign-in with real
        MFA is not configured (H-6).
      </p>
      {error !== null ? <ErrorState error={error} /> : null}
      <p className="note">
        Emergency containment does not need this sign-in: open <a href="#/containment">Containment</a>{' '}
        or use the emergency CLI.
      </p>
    </main>
  );
}
