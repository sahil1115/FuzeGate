-- Synthetic provider V2 (TEST FIXTURE, Phase 5). The provider enforces its own preconditions,
-- independently of FuzeGate:
-- * every order has a version (served as a strong ETag) that changes on every update, so a
--   conditional write bound to an old version is refused (412);
-- * every order has an immutable original payment and payment instrument (the only refund
--   recipient); a refund naming another payment is refused;
-- * idempotency keys are bound to the material request (order, amount, currency, payment): the
--   same key with a different request is refused (422) instead of being replayed.
-- All data is synthetic.

ALTER TABLE provider.orders
  ADD COLUMN version            bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN payment_id         text,
  ADD COLUMN payment_instrument text;

UPDATE provider.orders SET payment_id = 'pay-A-1', payment_instrument = 'pi-card-A-0001'
  WHERE tenant_id = 'tenant-acme' AND order_id = 'order-A-1';
UPDATE provider.orders SET payment_id = 'pay-B-1', payment_instrument = 'pi-card-B-0001'
  WHERE tenant_id = 'tenant-acme' AND order_id = 'order-B-1';
UPDATE provider.orders SET payment_id = 'pay-G-1', payment_instrument = 'pi-card-G-0001'
  WHERE tenant_id = 'tenant-globex' AND order_id = 'order-G-1';

-- Further synthetic orders for Phase 5 component tests. Each test that changes provider state uses
-- its own order, so tests do not depend on each other.
INSERT INTO provider.orders
  (tenant_id, order_id, customer_id, status, items, currency, total_minor, payment_id,
   payment_instrument) VALUES
  ('tenant-acme', 'order-A-2', 'cust-A', 'DELIVERED', ARRAY['Tea towel set'], 'USD', 3000,
   'pay-A-2', 'pi-card-A-0001'),
  ('tenant-acme', 'order-A-3', 'cust-A', 'DELIVERED', ARRAY['Replacement mug'], 'USD', 2000,
   'pay-A-3', 'pi-card-A-0001'),
  ('tenant-acme', 'order-A-4', 'cust-A', 'DELIVERED', ARRAY['Imported teapot'], 'EUR', 1500,
   'pay-A-4', 'pi-card-A-0002'),
  ('tenant-acme', 'order-A-5', 'cust-A', 'DELIVERED', ARRAY['Coaster set'], 'USD', 4000,
   'pay-A-5', 'pi-card-A-0001'),
  ('tenant-acme', 'order-A-6', 'cust-A', 'DELIVERED', ARRAY['Placemats'], 'USD', 5000,
   'pay-A-6', 'pi-card-A-0001'),
  ('tenant-acme', 'order-A-7', 'cust-A', 'DELIVERED', ARRAY['Napkins'], 'USD', 1000,
   'pay-A-7', 'pi-card-A-0001'),
  ('tenant-acme', 'order-A-8', 'cust-A', 'DELIVERED', ARRAY['Candles'], 'USD', 1200,
   'pay-A-8', 'pi-card-A-0001');

ALTER TABLE provider.orders
  ALTER COLUMN payment_id SET NOT NULL,
  ALTER COLUMN payment_instrument SET NOT NULL;

CREATE FUNCTION provider.version_order() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.tenant_id, NEW.order_id, NEW.currency, NEW.total_minor, NEW.payment_id,
      NEW.payment_instrument)
     IS DISTINCT FROM
     (OLD.tenant_id, OLD.order_id, OLD.currency, OLD.total_minor, OLD.payment_id,
      OLD.payment_instrument) THEN
    RAISE EXCEPTION 'provider: order identity, currency, total and payment are immutable';
  END IF;
  NEW.version := OLD.version + 1;
  RETURN NEW;
END
$$;
CREATE TRIGGER orders_versioned BEFORE UPDATE ON provider.orders
  FOR EACH ROW EXECUTE FUNCTION provider.version_order();

-- Refund records carry the payment they went to and the fingerprint their key is bound to.
ALTER TABLE provider.refunds
  ADD COLUMN payment_id          text,
  ADD COLUMN request_fingerprint text;
