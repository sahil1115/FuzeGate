-- Synthetic provider V5 (TEST FIXTURE, Phase 12): the synthetic customer-reply sink.
-- * Every customer has one registered contact channel with a synthetic address under
--   example.test (reserved; nothing is ever delivered anywhere) and a contact-record version.
-- * Every ticket has a version (served with the ticket).
-- * A reply is delivered to the ticket's own customer through that customer's registered channel:
--   the caller names neither address nor channel, and a reply whose expected recipient or versions
--   no longer match is refused with no effect. Replies are append-only and idempotent by key; the
--   body is kept so tests can inspect exactly which bytes left FuzeGate.
-- All data is synthetic.

ALTER TABLE provider.customers
  ADD COLUMN channel         text NOT NULL DEFAULT 'EMAIL' CHECK (channel IN ('EMAIL', 'PORTAL')),
  ADD COLUMN contact_address text CHECK (contact_address ~ '^[a-z0-9.-]+@[a-z0-9.-]+\.example\.test$'),
  ADD COLUMN contact_version bigint NOT NULL DEFAULT 1 CHECK (contact_version >= 1);

ALTER TABLE provider.tickets
  ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version >= 1);

CREATE FUNCTION provider.version_contact() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.channel, NEW.contact_address, NEW.display_name)
     IS DISTINCT FROM (OLD.channel, OLD.contact_address, OLD.display_name) THEN
    NEW.contact_version := OLD.contact_version + 1;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER customers_contact_versioned BEFORE UPDATE ON provider.customers
  FOR EACH ROW EXECUTE FUNCTION provider.version_contact();

CREATE FUNCTION provider.version_ticket() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.version := OLD.version + 1;
  RETURN NEW;
END
$$;
CREATE TRIGGER tickets_versioned BEFORE UPDATE ON provider.tickets
  FOR EACH ROW EXECUTE FUNCTION provider.version_ticket();

CREATE TABLE provider.replies (
  reply_id        text PRIMARY KEY,
  tenant_id       text NOT NULL,
  ticket_id       text NOT NULL,
  customer_id     text NOT NULL,
  channel         text NOT NULL,
  address         text NOT NULL,
  body            text NOT NULL,
  bytes           integer NOT NULL CHECK (bytes BETWEEN 1 AND 8192),
  fingerprint     text NOT NULL,
  idempotency_key text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, ticket_id) REFERENCES provider.tickets (tenant_id, ticket_id)
);
CREATE TRIGGER replies_append_only BEFORE UPDATE OR DELETE ON provider.replies
  FOR EACH ROW EXECUTE FUNCTION provider.forbid_mutation();
