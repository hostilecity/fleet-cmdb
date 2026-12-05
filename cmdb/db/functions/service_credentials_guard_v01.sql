CREATE OR REPLACE FUNCTION service_credentials_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  predecessor service_credentials%ROWTYPE;
BEGIN
  -- Credentials are revoked or replaced, never deleted (OP-CREDS #346).
  IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
    RAISE EXCEPTION 'service credentials are revoked, never deleted: % is not allowed', TG_OP
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  -- A credential joins a lineage only as the replace of the lineage's live credential (owner, 2026-12-05): the
  -- predecessor must be unrevoked (expired is allowed), and inserting its successor revokes it, here, in the same
  -- statement. So no row can adopt a lineage whose live credential was revoked, or fork one (the unique index on
  -- replaced_from_id refuses a second successor; the constraints and the composite foreign key keep the lineage id).
  IF TG_OP = 'INSERT' THEN
    IF NEW.replaced_from_id IS NOT NULL THEN
      SELECT * INTO predecessor FROM service_credentials WHERE id = NEW.replaced_from_id FOR UPDATE;
      IF FOUND AND predecessor.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'service credential % is revoked: a credential joins a lineage only by replacing its live credential', NEW.replaced_from_id
          USING ERRCODE = 'check_violation';
      END IF;
      UPDATE service_credentials SET revoked_at = COALESCE(NEW.created_at, now()), updated_at = COALESCE(NEW.created_at, now())
       WHERE id = NEW.replaced_from_id;
    END IF;
    RETURN NEW;
  END IF;

  -- A credential's place in its lineage never changes, and a revocation is never undone or rewritten.
  IF NEW.id IS DISTINCT FROM OLD.id OR NEW.lineage_id IS DISTINCT FROM OLD.lineage_id OR NEW.replaced_from_id IS DISTINCT FROM OLD.replaced_from_id THEN
    RAISE EXCEPTION 'a service credential''s id, lineage, and predecessor never change'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'a revoked service credential stays revoked'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;
