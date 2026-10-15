-- Console tenant-containment summary (CTS-D3, approved 2026-10-05 for the provisional ENV-LOCAL slice;
-- ADR-0019 note).
--
-- A read-only SECURITY DEFINER function, owned by the migration owner, that the control service
-- calls for the console session's re-resolved tenant and principal. It is the ONLY access the control
-- role gets to containment state: the control role keeps no SELECT on kill_switches or kill_leases and
-- no EXECUTE on kill_lease_current. The function does not authenticate a browser: the control service
-- authenticates the session and passes only the tenant and principal it re-resolved; the function
-- then re-checks, in the same statement, that the principal is ACTIVE in that tenant and holds an
-- unrevoked ACTION_APPROVER, TASK_ACTIVATOR or TASK_CHANGE_REVIEWER role. Otherwise it returns
-- authorized = false and no state at all.
--
-- One statement, one snapshot: observed_at is statement_timestamp(), the start of the statement
-- whose snapshot the values come from (READ COMMITTED takes it at statement start), so a change
-- committed after it is not reflected. Fail closed: a missing kill state is NO_RECORD (never
-- permitting), a missing fence row counts as blocking, and the lease is current only as the
-- executor's own kill_lease_current says (LIVE at exactly the current generation, unexpired).
-- Nothing global is returned: no recovery epoch, holds, effects, journal state, kill generation,
-- lease holder or expiry, operator or other tenant.

CREATE FUNCTION fuzegate.console_tenant_containment(p_tenant text, p_principal text)
RETURNS TABLE (authorized boolean, kill_state text, lease_current boolean, fence_blocks boolean,
               observed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH who AS (
    SELECT EXISTS (
      SELECT 1 FROM fuzegate.principals p
       WHERE p.tenant_id = p_tenant AND p.principal_id = p_principal AND p.status = 'ACTIVE'
         AND EXISTS (SELECT 1 FROM fuzegate.control_roles r
                      WHERE r.tenant_id = p_tenant AND r.principal_id = p_principal
                        AND r.revoked_at IS NULL
                        AND r.role IN ('ACTION_APPROVER', 'TASK_ACTIVATOR',
                                       'TASK_CHANGE_REVIEWER'))) AS ok
  )
  SELECT w.ok,
         CASE WHEN w.ok THEN coalesce(k.state, 'NO_RECORD') END,
         CASE WHEN w.ok THEN coalesce(k.state = 'LIVE'
                                      AND fuzegate.kill_lease_current(p_tenant, k.generation),
                                      false) END,
         CASE WHEN w.ok THEN coalesce((SELECT f.state <> 'OPEN'
                                         FROM fuzegate.recovery_status() f), true) END,
         statement_timestamp()
    FROM who w
    LEFT JOIN fuzegate.kill_switches k ON w.ok AND k.tenant_id = p_tenant
$$;

REVOKE ALL ON FUNCTION fuzegate.console_tenant_containment(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.console_tenant_containment(text, text) TO fuzegate_control;
