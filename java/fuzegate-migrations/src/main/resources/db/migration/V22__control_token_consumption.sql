-- D-G3-01 slice A (ADR-0024 narrow decision record, provisional ENV-LOCAL): shared single use of
-- control-plane tokens. Trusted-workflow tokens and broker-to-control service tokens are accepted
-- at most once per (issuer, audience, token id) across every control replica sharing this
-- database, judged on the DATABASE clock. Consumption commits in its own transaction before any
-- business work; the control service proceeds only after that commit is confirmed.
--
-- Scope and limits:
--   * One intact database history only. A restore, a promotion that loses commits or loss of the
--     database removes records; restored rows are never freshness evidence. No restore floor here
--     (D-G3-02 is deferred). The V17/V18 fence is unchanged.
--   * Caller binding is by EXECUTE privilege on the function (granted to fuzegate_control only),
--     never by current_user inside the SECURITY DEFINER body (that is the definer), and never by
--     the caller-supplied audience alone: the audience must also equal the one this function serves.
--
-- Time rules (t = clock_timestamp(), skew = 30 s, maximum lifetime = 2 min), matching
-- TokenVerifier: accept iff exp > iat, exp - iat <= 2 min, iat <= t + skew,
-- nbf IS NULL OR nbf <= t + skew, and t < exp + skew. retain_until = exp + skew. After the insert
-- (which may have waited on a conflicting row) the expiry is re-checked: t' >= retain_until
-- refuses and undoes the insert.
--
-- Purge deletes a row only when retain_until < t - 5 min. Purge safety assumes one primary whose
-- clock never steps backwards by 5 minutes or more. Under that assumption a purged token can never
-- be accepted again: any later insert of its key re-checks expiry on a clock already past
-- retain_until. Target clock discipline is not proven here (BLOCKED).

CREATE TABLE fuzegate.consumed_tokens (
  issuer       text NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512
                                    AND issuer !~ '[[:cntrl:]]'),
  audience     text NOT NULL CHECK (audience = 'fuzegate-control'),
  token_id     text NOT NULL CHECK (char_length(token_id) BETWEEN 1 AND 256
                                    AND token_id !~ '[[:cntrl:]]'),
  token_type   text NOT NULL CHECK (token_type IN ('fuzegate-workflow+jwt', 'fuzegate-service+jwt')),
  issued_at    timestamptz NOT NULL,
  not_before   timestamptz,
  expires_at   timestamptz NOT NULL,
  retain_until timestamptz NOT NULL,
  consumed_at  timestamptz NOT NULL,
  PRIMARY KEY (issuer, audience, token_id),
  CHECK (expires_at > issued_at AND expires_at - issued_at <= interval '2 minutes'),
  CHECK (retain_until = expires_at + interval '30 seconds')
);
CREATE INDEX consumed_tokens_retention ON fuzegate.consumed_tokens (retain_until);

-- Rows never change. Deletion happens only through purge_control_tokens (no role holds DELETE).
CREATE TRIGGER consumed_tokens_immutable BEFORE UPDATE ON fuzegate.consumed_tokens
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER consumed_tokens_no_truncate BEFORE TRUNCATE ON fuzegate.consumed_tokens
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Records single use of one verified control-plane token. Returns CONSUMED, REPLAYED, EXPIRED,
-- NOT_YET_VALID, LIFETIME_TOO_LONG, WRONG_AUDIENCE, WRONG_TYPE or INVALID. Only CONSUMED writes a
-- row; the caller must still commit and confirm that commit before acting.
CREATE FUNCTION fuzegate.consume_control_token(
  p_issuer text, p_audience text, p_token_type text, p_token_id text,
  p_issued_at timestamptz, p_not_before timestamptz, p_expires_at timestamptz)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '5s' AS $$
DECLARE
  v_skew constant interval := interval '30 seconds';
  v_lifetime constant interval := interval '2 minutes';
  v_now timestamptz;
  v_retain timestamptz;
  v_rows integer;
BEGIN
  IF p_audience IS DISTINCT FROM 'fuzegate-control' THEN
    RETURN 'WRONG_AUDIENCE';
  END IF;
  IF p_token_type IS NULL
     OR p_token_type NOT IN ('fuzegate-workflow+jwt', 'fuzegate-service+jwt') THEN
    RETURN 'WRONG_TYPE';
  END IF;
  IF p_issuer IS NULL OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer ~ '[[:cntrl:]]'
     OR p_token_id IS NULL OR char_length(p_token_id) NOT BETWEEN 1 AND 256
     OR p_token_id ~ '[[:cntrl:]]'
     OR p_issued_at IS NULL OR p_expires_at IS NULL OR p_expires_at <= p_issued_at THEN
    RETURN 'INVALID';
  END IF;
  IF p_expires_at - p_issued_at > v_lifetime THEN
    RETURN 'LIFETIME_TOO_LONG';
  END IF;
  v_now := clock_timestamp();
  IF p_issued_at > v_now + v_skew
     OR (p_not_before IS NOT NULL AND p_not_before > v_now + v_skew) THEN
    RETURN 'NOT_YET_VALID';
  END IF;
  v_retain := p_expires_at + v_skew;
  IF v_now >= v_retain THEN
    RETURN 'EXPIRED';
  END IF;
  BEGIN
    INSERT INTO fuzegate.consumed_tokens (issuer, audience, token_id, token_type, issued_at,
                                          not_before, expires_at, retain_until, consumed_at)
    VALUES (p_issuer, p_audience, p_token_id, p_token_type, p_issued_at, p_not_before,
            p_expires_at, v_retain, clock_timestamp())
    ON CONFLICT (issuer, audience, token_id) DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
      RETURN 'REPLAYED';
    END IF;
    -- The insert may have waited for a conflicting row that then disappeared (a rolled-back
    -- insert, or a purge): re-check expiry on the clock as it is now, and undo the insert if the
    -- token expired meanwhile.
    IF clock_timestamp() >= v_retain THEN
      RAISE EXCEPTION 'fuzegate: token expired while being consumed' USING ERRCODE = 'FGT01';
    END IF;
  EXCEPTION WHEN SQLSTATE 'FGT01' THEN
    RETURN 'EXPIRED';
  END;
  RETURN 'CONSUMED';
END
$$;

-- Deletes at most p_limit control-plane consumption rows that are safely expired
-- (retain_until < clock_timestamp() - 5 minutes), oldest first. Unexpired rows are never deleted.
CREATE FUNCTION fuzegate.purge_control_tokens(p_limit integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '2s' AS $$
DECLARE
  v_count integer;
BEGIN
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
    RAISE EXCEPTION 'fuzegate: purge limit must be 1 to 10000' USING ERRCODE = 'check_violation';
  END IF;
  DELETE FROM fuzegate.consumed_tokens c
   WHERE (c.issuer, c.audience, c.token_id) IN (
     SELECT t.issuer, t.audience, t.token_id FROM fuzegate.consumed_tokens t
      WHERE t.audience = 'fuzegate-control'
        AND t.retain_until < clock_timestamp() - interval '5 minutes'
      ORDER BY t.retain_until
      LIMIT p_limit
      FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END
$$;

REVOKE ALL ON fuzegate.consumed_tokens FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.consume_control_token(text, text, text, text, timestamptz, timestamptz, timestamptz),
  fuzegate.purge_control_tokens(integer)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  fuzegate.consume_control_token(text, text, text, text, timestamptz, timestamptz, timestamptz),
  fuzegate.purge_control_tokens(integer)
  TO fuzegate_control;
