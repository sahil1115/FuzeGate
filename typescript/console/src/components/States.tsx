import { useCallback, useEffect, useState } from 'react';
import { ApiError, type JsonObject } from '../api/http';

/** What a refusal code means to the human. Unknown codes are shown as the code itself. */
const MESSAGES: Record<string, string> = {
  UNAUTHENTICATED: 'Your session has ended. Sign in again.',
  NOT_FOUND: 'Not found in your tenant.',
  CSRF_REJECTED: 'The request was refused because it did not come from this console.',
  ORIGIN_REJECTED: 'The request was refused because it did not come from this console.',
  MFA_REQUIRED: 'This decision needs multi-factor authentication. Sign in again with MFA.',
  APPROVER_ROLE_MISSING: 'You do not hold the approver role for this operation.',
  NOT_AUTHORIZED: 'You are not authorized for this.',
  SELF_APPROVAL_FORBIDDEN: 'You cannot approve your own request here.',
  INITIATOR_CONFIRMATION_REQUIRED: 'The initiator must also confirm this action.',
  ALREADY_DECIDED: 'You have already decided on this request.',
  PREVIEW_CHANGED: 'The preview changed after you loaded it. Review the new preview.',
  TASK_STALE: 'The task changed after this preview was made. A new approval is required.',
  APPROVAL_CLOSED: 'This request is closed. Nothing was changed.',
  APPROVAL_EXPIRED: 'This request expired. A new approval is required.',
  CONFIRMATION_REQUIRED: 'Type every confirmation field exactly.',
  CONFIRMATION_MISMATCH: 'A typed value does not match the trusted value.',
  AUTHENTICATION_STALE: 'Your sign-in is too old for this decision. Sign in again.',
  CONFLICT: 'The task changed meanwhile. Reload and review again.',
  CLARIFICATION_REQUIRED: 'The draft needs clarification first.',
  TEMPLATE_BOUNDS: 'The draft exceeds the approved template bounds.',
  RATE_LIMITED: 'Too many requests. Try again shortly.',
  UNREACHABLE: 'The service could not be reached. Nothing was changed by this console.',
  SERVICE_UNAVAILABLE: 'The service is unavailable. Nothing was approved.',
  CONSOLE_NOT_CONFIGURED: 'The console backend is not configured.',
  IDENTITY_PROVIDER_UNAVAILABLE: 'The identity provider is unavailable.',
  MALFORMED_RESPONSE: 'The server response was not understood; nothing is shown from it.',
};

export function describe(error: unknown): { code: string; message: string } {
  const code =
    error instanceof ApiError ? error.code : error instanceof Error ? error.message : 'ERROR';
  return { code, message: MESSAGES[code] ?? `Refused: ${code}` };
}

export function Loading({ what }: { what: string }) {
  return (
    <p className="state" role="status" aria-live="polite">
      Loading {what}…
    </p>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const { code, message } = describe(error);
  return (
    <div className="state error" role="alert">
      <p>{message}</p>
      <p className="code">Code: {code}</p>
      {onRetry ? (
        <button type="button" onClick={onRetry}>
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return (
    <p className="state empty" role="status">
      {children}
    </p>
  );
}

export type Loaded =
  | { readonly state: 'loading' }
  | { readonly state: 'error'; readonly error: unknown }
  | { readonly state: 'ready'; readonly data: JsonObject };

/** Loads one server document; reload() fetches it again (never merges client edits into it). */
export function useLoad(load: () => Promise<JsonObject>, key: string): [Loaded, () => void] {
  const [generation, setGeneration] = useState(0);
  const [result, setResult] = useState<{ readonly tag: string; readonly value: Loaded } | null>(
    null,
  );
  const tag = `${key}#${generation}`;
  const reload = useCallback(() => {
    setGeneration((g) => g + 1);
  }, []);
  useEffect(() => {
    let live = true;
    load().then(
      (data) => {
        if (live) setResult({ tag, value: { state: 'ready', data } });
      },
      (error: unknown) => {
        if (live) setResult({ tag, value: { state: 'error', error } });
      },
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the tag identifies the document
  }, [tag]);
  // Until the answer for this exact document and generation arrives, it is loading.
  return [result !== null && result.tag === tag ? result.value : { state: 'loading' }, reload];
}

export type LoadedValue<T> =
  | { readonly state: 'loading' }
  | { readonly state: 'error'; readonly error: unknown }
  | { readonly state: 'ready'; readonly value: T };

/** Like useLoad, for a computed value rather than one server document. */
export function useLoadValue<T>(load: () => Promise<T>, key: string): [LoadedValue<T>, () => void] {
  const [generation, setGeneration] = useState(0);
  const [result, setResult] = useState<{ readonly tag: string; readonly value: LoadedValue<T> } | null>(
    null,
  );
  const tag = `${key}#${generation}`;
  const reload = useCallback(() => {
    setGeneration((g) => g + 1);
  }, []);
  useEffect(() => {
    let live = true;
    load().then(
      (value) => {
        if (live) setResult({ tag, value: { state: 'ready', value } });
      },
      (error: unknown) => {
        if (live) setResult({ tag, value: { state: 'error', error } });
      },
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the tag identifies the value
  }, [tag]);
  return [result !== null && result.tag === tag ? result.value : { state: 'loading' }, reload];
}
