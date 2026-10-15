-- LUW-P1 approver notice of unresolved same-target refunds (approved 2026-10-08 for the provisional
-- ENV-LOCAL slice; design docs/test-reports/luw-p1-unresolved-refund-notice-design.md §3, §16;
-- ADR-0012 and ADR-0019 notes).
--
-- ADVISORY ONLY. The notice tells a refund approver which OTHER refund actions of the same tenant,
-- for the same destination and the same order or payment, have not reached a final outcome. It
-- authorizes, blocks, deduplicates and locks nothing, and it is outside every approval digest: it is
-- not part of the preview, envelope, grant, vote or evidence.
--
-- One read-only SECURITY DEFINER reader, owned by the migration owner, that the control service
-- calls for the console session's re-resolved tenant and principal and the reviewed approval id.
-- It is the ONLY access the control role gets to resolved targets: the control role keeps no SELECT
-- on resolved_actions. The function does not authenticate anyone; it re-checks, inside its own
-- statement, that the principal is ACTIVE in that tenant and holds an unrevoked ACTION_APPROVER role
-- for refund.create, and otherwise returns authorized = false and nothing else.
--
-- One statement, one snapshot: the functions are STABLE, so every query inside sees the calling
-- statement's snapshot; observed_at is statement_timestamp(). No row or advisory lock is taken.
--
-- Fail closed (R2): missing, malformed, ambiguous or unknown data in the reviewed target or in any
-- inspected unresolved candidate raises an error (no detail in the message) instead of dropping the
-- candidate; the control service shows the whole observation as UNAVAILABLE, never as "none".
-- Bounds (R3): p_limit must be 1..10; candidate action ids are distinct (UNION and one-to-one
-- joins); every unresolved candidate of the tenant is checked before limiting, and truncation is
-- decided by a further MATCHING item. The partial indexes below have exactly the predicates of the
-- candidate selection, so candidates come from in-flight work, not history.

-- The documented union (design §4): unresolved if ANY of the action state, the budget hold or the
-- recorded effect is unresolved. A null reservation or ledger state means "no row". Unknown values
-- raise rather than evaluate to false.
CREATE FUNCTION fuzegate.refund_outcome_unresolved(
  p_action_state text, p_reservation_state text, p_ledger_status text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF p_action_state IS NULL OR p_action_state NOT IN (
       'PROPOSED', 'VALIDATED', 'DENIED', 'AWAITING_APPROVAL', 'READY', 'RESERVED',
       'INTENT_COMMITTED', 'DISPATCHING', 'SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN',
       'CANCEL_REQUESTED', 'CANCELLED', 'RECONCILED') THEN
    RAISE EXCEPTION 'fuzegate: unknown action state' USING ERRCODE = 'data_exception';
  END IF;
  IF p_reservation_state IS NOT NULL
     AND p_reservation_state NOT IN ('HELD', 'HELD_UNKNOWN', 'SETTLED', 'RELEASED') THEN
    RAISE EXCEPTION 'fuzegate: unknown reservation state' USING ERRCODE = 'data_exception';
  END IF;
  IF p_ledger_status IS NOT NULL
     AND p_ledger_status NOT IN ('RESERVED', 'UNKNOWN', 'CONFIRMED', 'NONE') THEN
    RAISE EXCEPTION 'fuzegate: unknown ledger status' USING ERRCODE = 'data_exception';
  END IF;
  RETURN p_action_state IN ('AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED',
                            'DISPATCHING', 'UNKNOWN', 'CANCEL_REQUESTED')
      OR coalesce(p_reservation_state IN ('HELD', 'HELD_UNKNOWN'), false)
      OR coalesce(p_ledger_status IN ('RESERVED', 'UNKNOWN'), false);
END
$$;

-- The trusted correlation key of one resolved refund (ResolvedAction.toJson, design §16 R2):
-- action_id and identity.tenant_id must repeat the row's; operation must be refund.create; targets
-- must hold exactly one ORDER and one PAYMENT with string resource ids; destination.destination_id
-- must be a string; operation_arguments."refund.create".amount must be {minor_units > 0, currency}.
-- Anything else raises.
CREATE FUNCTION fuzegate.refund_target_key(
  p_tenant text, p_action text, p_body bytea,
  OUT destination_id text, OUT order_id text, OUT payment_id text, OUT amount jsonb)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  b jsonb;
  n_order integer;
  n_payment integer;
BEGIN
  IF p_body IS NULL OR p_tenant IS NULL OR p_action IS NULL THEN
    RAISE EXCEPTION 'fuzegate: refund target unavailable' USING ERRCODE = 'data_exception';
  END IF;
  b := pg_catalog.convert_from(p_body, 'UTF8')::jsonb;
  IF pg_catalog.jsonb_typeof(b) IS DISTINCT FROM 'object'
     OR (b ->> 'action_id') IS DISTINCT FROM p_action
     OR (b ->> 'operation') IS DISTINCT FROM 'refund.create'
     OR (b #>> '{identity,tenant_id}') IS DISTINCT FROM p_tenant
     OR pg_catalog.jsonb_typeof(b -> 'targets') IS DISTINCT FROM 'array'
     OR pg_catalog.jsonb_typeof(b #> '{destination,destination_id}') IS DISTINCT FROM 'string' THEN
    RAISE EXCEPTION 'fuzegate: refund target malformed' USING ERRCODE = 'data_exception';
  END IF;
  SELECT count(*) FILTER (WHERE t ->> 'kind' = 'ORDER'),
         count(*) FILTER (WHERE t ->> 'kind' = 'PAYMENT'),
         max(t ->> 'resource_id') FILTER (WHERE t ->> 'kind' = 'ORDER'
                                          AND pg_catalog.jsonb_typeof(t -> 'resource_id') = 'string'),
         max(t ->> 'resource_id') FILTER (WHERE t ->> 'kind' = 'PAYMENT'
                                          AND pg_catalog.jsonb_typeof(t -> 'resource_id') = 'string')
    INTO n_order, n_payment, order_id, payment_id
    FROM pg_catalog.jsonb_array_elements(b -> 'targets') AS t;
  IF n_order IS DISTINCT FROM 1 OR n_payment IS DISTINCT FROM 1
     OR order_id IS NULL OR payment_id IS NULL OR order_id = '' OR payment_id = '' THEN
    RAISE EXCEPTION 'fuzegate: refund target ambiguous' USING ERRCODE = 'data_exception';
  END IF;
  destination_id := b #>> '{destination,destination_id}';
  amount := b #> '{operation_arguments,refund.create,amount}';
  IF destination_id = ''
     OR pg_catalog.jsonb_typeof(amount) IS DISTINCT FROM 'object'
     OR pg_catalog.jsonb_typeof(amount -> 'minor_units') IS DISTINCT FROM 'number'
     OR (amount ->> 'minor_units') !~ '^[1-9][0-9]{0,15}$'
     OR pg_catalog.jsonb_typeof(amount -> 'currency') IS DISTINCT FROM 'string'
     OR (amount ->> 'currency') !~ '^[A-Z]{3}$' THEN
    RAISE EXCEPTION 'fuzegate: refund amount malformed' USING ERRCODE = 'data_exception';
  END IF;
  amount := pg_catalog.jsonb_build_object('minor_units', (amount ->> 'minor_units')::bigint,
                                          'currency', amount ->> 'currency');
END
$$;

CREATE FUNCTION fuzegate.console_prior_refund_notice(
  p_tenant text, p_principal text, p_approval_id text, p_limit integer)
RETURNS TABLE (authorized boolean, applicable boolean, observed_at timestamptz, truncated boolean,
               items jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
  v_action text;
  v_operation text;
  v_task text;
  v_key record;
  v_candidate record;
  v_found record;
  v_matches jsonb := '[]'::jsonb;
  v_items jsonb;
BEGIN
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10 THEN
    RAISE EXCEPTION 'fuzegate: notice limit out of range' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_tenant IS NULL OR p_principal IS NULL OR p_approval_id IS NULL THEN
    RAISE EXCEPTION 'fuzegate: notice caller missing' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  -- Authorization, in this statement: an ACTIVE principal with an unrevoked refund approver role.
  IF NOT EXISTS (SELECT 1 FROM fuzegate.principals p
                  WHERE p.tenant_id = p_tenant AND p.principal_id = p_principal
                    AND p.status = 'ACTIVE')
     OR NOT EXISTS (SELECT 1 FROM fuzegate.control_roles r
                     WHERE r.tenant_id = p_tenant AND r.principal_id = p_principal
                       AND r.role = 'ACTION_APPROVER' AND r.operation = 'refund.create'
                       AND r.revoked_at IS NULL) THEN
    RETURN QUERY SELECT false, NULL::boolean, NULL::timestamptz, NULL::boolean, NULL::jsonb;
    RETURN;
  END IF;
  -- The reviewed approval, only within the caller's tenant. Another tenant's id and a missing id
  -- raise the same error and reveal nothing.
  SELECT q.action_id, q.operation, q.task_id INTO v_action, v_operation, v_task
    FROM fuzegate.approval_requests q
   WHERE q.approval_id = p_approval_id AND q.tenant_id = p_tenant;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fuzegate: notice approval unavailable' USING ERRCODE = 'data_exception';
  END IF;
  IF v_operation IS DISTINCT FROM 'refund.create' THEN
    RETURN QUERY SELECT true, false, statement_timestamp(), NULL::boolean, NULL::jsonb;
    RETURN;
  END IF;
  SELECT * INTO v_key
    FROM fuzegate.refund_target_key(
           p_tenant, v_action,
           (SELECT ra.canonical_body FROM fuzegate.resolved_actions ra
             WHERE ra.action_id = v_action AND ra.tenant_id = p_tenant));
  -- Every unresolved candidate of the tenant (distinct ids), from the three partial indexes.
  FOR v_candidate IN
    SELECT k.action_id, a.tenant_id, a.operation, a.state, a.task_id, a.created_at,
           r.state AS reservation_state, r.tenant_id AS reservation_tenant,
           l.status AS ledger_status, l.tenant_id AS ledger_tenant,
           ra.canonical_body, ra.tenant_id AS body_tenant
      FROM (SELECT x.action_id FROM fuzegate.actions x
             WHERE x.tenant_id = p_tenant AND x.operation = 'refund.create'
               AND x.state IN ('AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED',
                               'DISPATCHING', 'UNKNOWN', 'CANCEL_REQUESTED')
            UNION
            SELECT y.action_id FROM fuzegate.reservations y
             WHERE y.tenant_id = p_tenant AND y.state IN ('HELD', 'HELD_UNKNOWN')
            UNION
            SELECT z.action_id FROM fuzegate.side_effect_ledger z
             WHERE z.tenant_id = p_tenant AND z.status IN ('RESERVED', 'UNKNOWN')) AS k
      LEFT JOIN fuzegate.actions a ON a.action_id = k.action_id
      LEFT JOIN fuzegate.reservations r ON r.action_id = k.action_id
      LEFT JOIN fuzegate.side_effect_ledger l ON l.action_id = k.action_id
      LEFT JOIN fuzegate.resolved_actions ra ON ra.action_id = k.action_id
     WHERE k.action_id <> v_action
  LOOP
    -- A candidate whose records disagree on the tenant, or that has no action, is inconsistent:
    -- fail the observation rather than drop it (and say nothing about it).
    IF v_candidate.tenant_id IS DISTINCT FROM p_tenant
       OR (v_candidate.reservation_state IS NOT NULL
           AND v_candidate.reservation_tenant IS DISTINCT FROM p_tenant)
       OR (v_candidate.ledger_status IS NOT NULL
           AND v_candidate.ledger_tenant IS DISTINCT FROM p_tenant) THEN
      RAISE EXCEPTION 'fuzegate: notice candidate inconsistent' USING ERRCODE = 'data_exception';
    END IF;
    IF v_candidate.operation IS DISTINCT FROM 'refund.create' THEN
      CONTINUE;  -- a hold of another operation (for example customer.reply) is not a refund
    END IF;
    IF NOT fuzegate.refund_outcome_unresolved(v_candidate.state, v_candidate.reservation_state,
                                              v_candidate.ledger_status) THEN
      CONTINUE;
    END IF;
    SELECT * INTO v_found
      FROM fuzegate.refund_target_key(
             p_tenant, v_candidate.action_id,
             CASE WHEN v_candidate.body_tenant = p_tenant THEN v_candidate.canonical_body END);
    IF v_found.destination_id = v_key.destination_id
       AND (v_found.order_id = v_key.order_id OR v_found.payment_id = v_key.payment_id) THEN
      v_matches := v_matches || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object(
        'action_id', v_candidate.action_id,
        'action_state', v_candidate.state,
        'reservation_state', v_candidate.reservation_state,
        'effect_status', v_candidate.ledger_status,
        'amount', v_found.amount,
        'created_at', pg_catalog.to_char(v_candidate.created_at AT TIME ZONE 'UTC',
                                         'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
        'same_task', v_candidate.task_id IS NOT DISTINCT FROM v_task,
        'matched_on', CASE
           WHEN v_found.order_id = v_key.order_id AND v_found.payment_id = v_key.payment_id
             THEN '["ORDER", "PAYMENT"]'::jsonb
           WHEN v_found.order_id = v_key.order_id THEN '["ORDER"]'::jsonb
           ELSE '["PAYMENT"]'::jsonb END));
    END IF;
  END LOOP;
  -- Newest first (millisecond creation time as shown), then action id in byte order.
  SELECT coalesce(pg_catalog.jsonb_agg(s.e ORDER BY s.e ->> 'created_at' DESC,
                                       (s.e ->> 'action_id') COLLATE "C"), '[]'::jsonb)
    INTO v_items
    FROM (SELECT e FROM pg_catalog.jsonb_array_elements(v_matches) AS e
           ORDER BY e ->> 'created_at' DESC, (e ->> 'action_id') COLLATE "C"
           LIMIT p_limit) AS s;
  RETURN QUERY SELECT true, true, statement_timestamp(),
                      pg_catalog.jsonb_array_length(v_matches) > p_limit, v_items;
END
$$;

-- Partial indexes with exactly the candidate predicates above (in-flight work only).
CREATE INDEX actions_unresolved_refunds ON fuzegate.actions (tenant_id, created_at)
  WHERE operation = 'refund.create'
    AND state IN ('AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED', 'DISPATCHING',
                  'UNKNOWN', 'CANCEL_REQUESTED');
CREATE INDEX reservations_held_by_tenant ON fuzegate.reservations (tenant_id)
  WHERE state IN ('HELD', 'HELD_UNKNOWN');
CREATE INDEX side_effect_ledger_unresolved_by_tenant ON fuzegate.side_effect_ledger (tenant_id)
  WHERE status IN ('RESERVED', 'UNKNOWN');

REVOKE ALL ON FUNCTION fuzegate.refund_outcome_unresolved(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.refund_target_key(text, text, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.console_prior_refund_notice(text, text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.console_prior_refund_notice(text, text, text, integer)
  TO fuzegate_control;
