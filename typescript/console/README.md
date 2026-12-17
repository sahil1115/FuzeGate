# FuzeGate console (Phase 13 local prototype)

TypeScript/React views: the approval inbox and detail, action timelines, budgets and
reservations, policy references, evidence digest references, coverage status, task setup from
approved templates, and task detail and review. Also containment through the supervisor's
independent admin route. **Java remains the sole authority:** every decision is checked again by
the backend, and the browser can never alter backend-authorized actions (ADR-0019).

- **Backends:**
  - `/console/v1/*` is the control service's session gateway: an HttpOnly `__Host-` cookie
    session plus a CSRF token held in memory;
  - `/v1/admin/*` is the supervisor's admin route, using single-use operator tokens minted by
    the emergency CLI.
  Both are served same-origin, via a reverse proxy in deployment; in development, the Vite proxy
  uses `FUZEGATE_CONTROL_URL` and `FUZEGATE_SUPERVISOR_URL`.
- **Security headers:** `security-headers.ts` holds the CSP and other headers every server of
  the built files must send.
- **Inert rendering:** untrusted text is rendered inert. There is no raw HTML, no remote
  resource, no browser storage and no data-built links; lint enforces the bans.
- **Checks:**
  - `python scripts/dev.py console-install`
  - `python scripts/dev.py console-check`
  - `python scripts/dev.py console-e2e`
