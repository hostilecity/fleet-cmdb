CREATE TRIGGER service_credentials_no_truncate
  BEFORE TRUNCATE ON service_credentials
  FOR EACH STATEMENT
  EXECUTE FUNCTION service_credentials_guard();
