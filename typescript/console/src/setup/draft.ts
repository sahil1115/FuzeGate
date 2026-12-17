/**
 * ENV-LOCAL setup-draft model (ADR-0025 local draft-UI boundary). A draft is untrusted input: the
 * requested mode is a request, never a trusted admission fact, and nothing here verifies, approves,
 * activates or applies anything. Values are non-secret references only; the browser never fetches
 * a URL typed into a draft.
 */

export type Mode = 'ENTERPRISE_CUSTOMER_OPERATED' | 'MANAGED_INDIVIDUAL';
export const MODES: readonly Mode[] = ['ENTERPRISE_CUSTOMER_OPERATED', 'MANAGED_INDIVIDUAL'];

export const DRAFT_SCHEMA = 'fuzegate.setup-draft.v1';

export const DRAFT_NOTICE =
  'UNTRUSTED DRAFT INPUT. Information supplied in a local preview only: not verified, not approved, ' +
  'not an admission fact and unsuitable for direct application as deployment or authority ' +
  'configuration. Every value must be re-entered and verified through trusted administration.';

/** Who supplies a field. In managed-individual mode customers never supply platform custody. */
export type Owner = 'customer' | 'fuzegate';

export type Kind = 'text' | 'identifier' | 'https-url' | 'minutes' | 'days' | 'choice' | 'repo-path';

export interface FieldDef {
  readonly id: string;
  readonly row: string;
  readonly label: string;
  readonly help: string;
  readonly kind: Kind;
  readonly required: boolean;
  readonly choices?: readonly string[];
}

export interface StepDef {
  readonly id: string;
  readonly title: string;
  readonly intro: string;
  readonly owner: Owner;
  readonly fields: readonly FieldDef[];
}

const t = (
  id: string,
  row: string,
  label: string,
  help: string,
  kind: Kind = 'text',
  required = true,
  choices?: readonly string[],
): FieldDef => (choices === undefined ? { id, row, label, help, kind, required } : { id, row, label, help, kind, required, choices });

const SANDBOX = ['yes', 'no', 'unknown'] as const;

const ORG = (owner: Owner): StepDef => ({
  id: 'deployment',
  title: 'Organization and deployment',
  intro:
    owner === 'customer'
      ? 'Where your own private sandbox would run. Nothing is provisioned or checked from this form.'
      : 'Where FuzeGate would run the dedicated cell for this account. Supplied by FuzeGate, not by the customer.',
  owner,
  fields: [
    t('org_owner', 'TA-01', 'Organization or account owner', 'Who owns the account that hosts the cell.'),
    t('environment_name', 'TA-01', 'Environment name', 'A short identifier such as sandbox-eu-1 (letters, digits, dot, dash, underscore).', 'identifier'),
    t('network_boundary', 'TA-01', 'Private network boundary', 'The private network the cell lives in, with no public ingress, for example a VPC or private cluster name.'),
    t('home_cell_id', 'TA-01', 'Home cell ID', 'The single authority cell that would hold this tenant. An identifier, not a URL.', 'identifier'),
    t('sandbox_exists', 'TA-01', 'Does this sandbox exist today?', 'Answer honestly; "no" or "unknown" keeps target admission blocked.', 'choice', true, SANDBOX),
  ],
});

const HUMAN = (owner: Owner): StepDef => ({
  id: 'human-identity',
  title: 'Human identity',
  intro:
    'The login service (OIDC issuer) whose signed tokens prove who a person is. The address is recorded as text and is never contacted from this page.',
  owner,
  fields: [
    t('oidc_issuer', 'TA-03', 'OIDC issuer URL', 'An https address such as https://login.example.test/realm. Recording it does not verify it.', 'https-url'),
    t('mfa_claims', 'TA-03', 'Accepted MFA claims', 'Claim names and values that prove multi-factor sign-in, for example amr contains hwk. Unknown meanings stay open.'),
    t('auth_max_age', 'TA-03', 'Maximum sign-in age for approvals (minutes)', 'How recent a sign-in must be before an approval counts (1–1440).', 'minutes'),
    t('recovery_owner', 'TA-03', 'Account recovery owner', 'Who is responsible for recovering a locked or lost account.'),
    t('offboarding_owner', 'TA-03', 'Offboarding owner', 'Who removes access when a person leaves.'),
  ],
});

const OPERATOR = (owner: Owner): StepDef => ({
  id: 'operator-identity',
  title: 'Operator identity',
  intro:
    'A separate login and key root used only for the independent kill and recovery path, so a compromised customer login cannot operate it.',
  owner,
  fields: [
    t('operator_issuer', 'TA-04', 'Operator issuer URL', 'Must differ from the human identity issuer. Recorded as text only.', 'https-url'),
    t('operator_root_custodian', 'TA-04', 'Operator trust-root custodian', 'Who holds the operator trust root.'),
    t('operator_separation', 'TA-04', 'How it is kept separate', 'How the operator root is separated from the people who administer human logins.'),
  ],
});

const CUSTODY = (owner: Owner): StepDef => ({
  id: 'custody',
  title: 'Custody',
  intro:
    'Who owns each custody function and where it is held. Names and locations only: never enter keys, passwords or tokens.',
  owner,
  fields: [
    t('policy_author_custodian', 'TA-05', 'Policy author key custodian', 'Who holds the key that signs new policy.'),
    t('policy_reviewer_custodian', 'TA-05', 'Policy reviewer key custodian', 'Who holds the key that reviews policy expansions.'),
    t('policy_roster_owner', 'TA-05', 'Reviewer roster owner', 'Who decides which people may review policy.'),
    t('policy_rotation', 'TA-05', 'Key rotation cadence', 'How often signing keys are rotated, for example every 90 days.'),
    t('retirement_publisher', 'TA-06', 'Key-retirement publisher', 'Who announces that a signing key is retired.'),
    t('retirement_stale_denial', 'TA-06', 'How stale replicas are denied', 'How a lagging replica is stopped from accepting a retired key.'),
    t('witness_operator', 'TA-07', 'Evidence-witness operator', 'Who runs the witness that countersigns evidence checkpoints.'),
    t('witness_domain', 'TA-07', 'Witness account or trust domain', 'Must be separate from the data-plane administrators.'),
    t('witness_readers', 'TA-07', 'Who may read witness heads', 'Who can read the witness signed heads to check evidence.'),
    t('authority_operator', 'TA-08', 'Current-authority operator', 'Who runs the source of current kills, policy and operator trust. The evidence witness cannot stand in for it.'),
    t('authority_rollback', 'TA-08', 'Rollback resistance', 'How it resists rollback, for example a monotonic commitment held by someone else.'),
    t('authority_outage', 'TA-08', 'Behaviour during its outage', 'What happens when it is unavailable (it should deny, never allow).'),
    t('secret_store_owner', 'TA-09', 'Secret-store owner', 'Who owns the store holding downstream provider credentials.'),
    t('executor_access', 'TA-09', 'Executor-only access mechanism', 'How only the executor can read those credentials.'),
    t('retention_owner', 'TA-10', 'Write-once retention owner', 'Who owns the write-once (WORM) evidence storage.'),
    t('retention_days', 'TA-10', 'Retention period (days)', 'How long evidence is kept (1–36500 days).', 'days'),
    t('erasure_reviewer_1', 'TA-10', 'First erasure reviewer', 'One of two people who must both review an erasure.'),
    t('erasure_reviewer_2', 'TA-10', 'Second erasure reviewer', 'Must be a different person from the first reviewer.'),
  ],
});

const INCIDENT = (owner: Owner): StepDef => ({
  id: 'incident',
  title: 'Incident ownership',
  intro: 'Who handles incidents. Naming someone here does not establish staffing or availability.',
  owner,
  fields: [
    t('incident_primary', 'TA-11', 'Primary incident owner', 'Who is responsible first.'),
    t('incident_escalation', 'TA-11', 'Escalation contact', 'Who is contacted next.'),
    t('kill_path_operator', 'TA-11', 'Independent kill-path operator', 'Who can halt agents without depending on the normal request path.'),
  ],
});

const REVIEW_FIELDS: readonly FieldDef[] = [
  t('approver', 'TA-12', 'Who would approve the decision record', 'A name and role. Recording it here is not an approval.'),
  t('record_location', 'TA-12', 'Proposed repository record location', 'A relative repository path such as docs/deployment/decisions/ta-draft.md.', 'repo-path'),
];

export const ENTERPRISE_STEPS: readonly StepDef[] = [
  ORG('customer'),
  {
    id: 'administrators',
    title: 'Administrators',
    intro:
      'Accountable people. The attestor verifies each custody binding and must be a different person from the provisioner and the security administrator.',
    owner: 'customer',
    fields: [
      t('security_admin', 'TA-02', 'Customer security administrator', 'Name and role of the verified security administrator who sponsors the tenant.'),
      t('provisioner', 'TA-02', 'Provisioner', 'Who would create the tenant record.'),
      t('attestor', 'TA-02', 'Independent attestor', 'Who would verify custody bindings. Must differ from the provisioner and the security administrator.'),
    ],
  },
  HUMAN('customer'),
  OPERATOR('customer'),
  CUSTODY('customer'),
  INCIDENT('customer'),
  { id: 'review', title: 'Review', intro: 'Check what was supplied and what is missing.', owner: 'customer', fields: REVIEW_FIELDS },
];

/** Customer-owned information for a managed individual account. No platform custody. */
const MANAGED_CUSTOMER: StepDef = {
  id: 'your-account',
  title: 'Your account',
  intro:
    'What you, the individual customer, provide. FuzeGate runs the infrastructure; you never hold platform keys or custody.',
  owner: 'customer',
  fields: [
    t('account_owner', 'TA-02', 'Account owner name', 'Your name as the verified account owner.'),
    t('account_label', 'TA-02', 'Account label', 'A short identifier for your account (letters, digits, dot, dash, underscore).', 'identifier'),
    t(
      'second_approver',
      'TA-02',
      'Second approver (optional)',
      'Someone other than you who could approve high-risk actions. Without one, actions needing two people are denied.',
      'text',
      false,
    ),
  ],
};

const MANAGED_PLATFORM: readonly StepDef[] = [
  ORG('fuzegate'),
  {
    id: 'platform-administrators',
    title: 'FuzeGate administrators',
    intro: 'Supplied by FuzeGate. The attestor must differ from the FuzeGate provisioner and from the account owner.',
    owner: 'fuzegate',
    fields: [
      t('provisioner', 'TA-02', 'FuzeGate provisioner', 'Who at FuzeGate would create the tenant record.'),
      t('attestor', 'TA-02', 'Independent attestor', 'Who would verify custody bindings. Must differ from the provisioner and the account owner.'),
    ],
  },
  HUMAN('fuzegate'),
  OPERATOR('fuzegate'),
  CUSTODY('fuzegate'),
  INCIDENT('fuzegate'),
];

export const MANAGED_STEPS: readonly StepDef[] = [
  MANAGED_CUSTOMER,
  ...MANAGED_PLATFORM,
  { id: 'review', title: 'Review', intro: 'Check what was supplied and what is missing.', owner: 'customer', fields: REVIEW_FIELDS },
];

export function stepsFor(mode: Mode): readonly StepDef[] {
  return mode === 'MANAGED_INDIVIDUAL' ? MANAGED_STEPS : ENTERPRISE_STEPS;
}

export type Values = Readonly<Record<string, string>>;

export type FieldState =
  | { readonly status: 'missing' }
  | { readonly status: 'optional-empty' }
  | { readonly status: 'invalid'; readonly reason: string }
  | { readonly status: 'supplied' };

// Shapes that look like credentials or private keys. Matching values are refused, never exported.
const SECRET_SHAPES: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----/,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./, // JWT-like
  /\b(password|passwd|secret|token|api[_-]?key|client[_-]?secret)\s*[:=]/i,
  /\b(AKIA|ASIA)[A-Z0-9]{16}\b/,
  /\b[A-Za-z0-9+/]{40,}={0,2}\b/, // long opaque base64-like blob
];

export function looksSecret(value: string): boolean {
  return SECRET_SHAPES.some((p) => p.test(value));
}

const IDENTIFIER = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const REPO_PATH = /^(?!\/)(?!.*\.\.)(?!.*\/\/)[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
/** Control, zero-width, direction-changing and byte-order characters are refused in a draft. */
function hasHiddenCharacters(value: string): boolean {
  for (const ch of value) {
    const c = ch.codePointAt(0) ?? 0;
    if (
      c < 0x20 ||
      (c >= 0x7f && c <= 0x9f) ||
      (c >= 0x200b && c <= 0x200f) ||
      (c >= 0x202a && c <= 0x202e) ||
      (c >= 0x2066 && c <= 0x2069) ||
      c === 0xfeff
    ) {
      return true;
    }
  }
  return false;
}

function httpsUrl(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'Enter an absolute https address.';
  }
  if (url.protocol !== 'https:') return 'Only https addresses are accepted.';
  if (url.username !== '' || url.password !== '') return 'Addresses must not contain credentials.';
  if (url.search !== '' || url.hash !== '') return 'Addresses must not contain a query or fragment.';
  return null;
}

function integer(value: string, min: number, max: number): string | null {
  if (!/^\d{1,6}$/.test(value)) return `Enter a whole number from ${min} to ${max}.`;
  const n = Number(value);
  return n < min || n > max ? `Enter a whole number from ${min} to ${max}.` : null;
}

/** Format checks only. Passing them means "well formed", never "verified". */
export function checkField(def: FieldDef, raw: string | undefined): FieldState {
  const value = (raw ?? '').trim();
  if (value === '') return def.required ? { status: 'missing' } : { status: 'optional-empty' };
  if (value.length > 512) return { status: 'invalid', reason: 'Keep this under 512 characters.' };
  if (hasHiddenCharacters(value)) return { status: 'invalid', reason: 'Hidden or control characters are not accepted.' };
  if (looksSecret(value)) {
    return { status: 'invalid', reason: 'This looks like a secret. Enter a name or location, never a password, token or key.' };
  }
  let reason: string | null = null;
  switch (def.kind) {
    case 'identifier':
      reason = IDENTIFIER.test(value) ? null : 'Use letters, digits, dot, dash or underscore (up to 128).';
      break;
    case 'https-url':
      reason = httpsUrl(value);
      break;
    case 'minutes':
      reason = integer(value, 1, 1440);
      break;
    case 'days':
      reason = integer(value, 1, 36500);
      break;
    case 'choice':
      reason = def.choices?.includes(value) === true ? null : 'Choose one of the options.';
      break;
    case 'repo-path':
      reason = REPO_PATH.test(value) ? null : 'Use a relative repository path such as docs/deployment/decisions/ta-draft.md.';
      break;
    case 'text':
      break;
  }
  return reason === null ? { status: 'supplied' } : { status: 'invalid', reason };
}

const same = (a: string | undefined, b: string | undefined): boolean =>
  (a ?? '').trim() !== '' && (a ?? '').trim().toLowerCase() === (b ?? '').trim().toLowerCase();

/** Cross-field separation rules from ADR-0025 and the decision form. Reported, never enforced as approval. */
export function separationProblems(mode: Mode, v: Values): { field: string; reason: string }[] {
  const out: { field: string; reason: string }[] = [];
  if (same(v['attestor'], v['provisioner'])) out.push({ field: 'attestor', reason: 'The attestor must differ from the provisioner.' });
  if (mode === 'ENTERPRISE_CUSTOMER_OPERATED' && same(v['attestor'], v['security_admin'])) {
    out.push({ field: 'attestor', reason: 'The attestor must differ from the security administrator (the sponsor).' });
  }
  if (mode === 'MANAGED_INDIVIDUAL' && same(v['attestor'], v['account_owner'])) {
    out.push({ field: 'attestor', reason: 'The attestor must differ from the account owner.' });
  }
  if (mode === 'MANAGED_INDIVIDUAL' && same(v['second_approver'], v['account_owner'])) {
    out.push({ field: 'second_approver', reason: 'The account owner cannot be their own second approver.' });
  }
  if (same(v['operator_issuer'], v['oidc_issuer'])) {
    out.push({ field: 'operator_issuer', reason: 'The operator issuer must differ from the human identity issuer.' });
  }
  if (same(v['authority_operator'], v['witness_operator'])) {
    out.push({ field: 'authority_operator', reason: 'The evidence witness cannot also serve as the current-authority source.' });
  }
  if (same(v['erasure_reviewer_1'], v['erasure_reviewer_2'])) {
    out.push({ field: 'erasure_reviewer_2', reason: 'The two erasure reviewers must be different people.' });
  }
  return out;
}

export interface Assessment {
  readonly fields: Readonly<Record<string, FieldState>>;
  readonly missing: readonly FieldDef[];
  readonly invalid: readonly { def: FieldDef; reason: string }[];
  readonly supplied: number;
  readonly required: number;
}

export function assess(mode: Mode, v: Values, owners?: readonly Owner[]): Assessment {
  const fields: Record<string, FieldState> = {};
  const missing: FieldDef[] = [];
  const invalid: { def: FieldDef; reason: string }[] = [];
  let supplied = 0;
  let required = 0;
  const separation = new Map(separationProblems(mode, v).map((p) => [p.field, p.reason]));
  for (const step of stepsFor(mode)) {
    if (owners !== undefined && !owners.includes(step.owner)) continue;
    for (const def of step.fields) {
      let state = checkField(def, v[def.id]);
      const conflict = separation.get(def.id);
      if (state.status === 'supplied' && conflict !== undefined) state = { status: 'invalid', reason: conflict };
      fields[def.id] = state;
      if (def.required) required += 1;
      if (state.status === 'missing') missing.push(def);
      if (state.status === 'invalid') invalid.push({ def, reason: state.reason });
      if (state.status === 'supplied' && def.required) supplied += 1;
    }
  }
  return { fields, missing, invalid, supplied, required };
}

/** The exported draft: labelled untrusted, versioned, and holding only well-formed non-secret values. */
export function exportDraft(mode: Mode, v: Values, now: Date): string {
  const a = assess(mode, v);
  const entries: Record<string, unknown> = {};
  for (const step of stepsFor(mode)) {
    for (const def of step.fields) {
      const state = a.fields[def.id] ?? { status: 'missing' };
      const raw = (v[def.id] ?? '').trim();
      entries[def.id] = {
        row: def.row,
        supplied_by: step.owner,
        status: state.status,
        // Malformed or secret-looking values are never exported.
        value: state.status === 'supplied' ? raw : null,
      };
    }
  }
  const draft = {
    schema: DRAFT_SCHEMA,
    draft_status: 'UNTRUSTED_DRAFT',
    notice: DRAFT_NOTICE,
    requested_mode: mode,
    trusted_admission_fact: false,
    information_supplied: true,
    verified: false,
    approved: false,
    environment: 'ENV-LOCAL development preview',
    exported_at: now.toISOString(),
    fields: entries,
    missing: a.missing.map((d) => d.id),
    invalid: a.invalid.map((i) => i.def.id),
  };
  return `${JSON.stringify(draft, null, 2)}\n`;
}
