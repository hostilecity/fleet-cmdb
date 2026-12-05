CREATE TRIGGER service_credentials_guard
  BEFORE INSERT OR UPDATE OR DELETE ON service_credentials
  FOR EACH ROW
  EXECUTE FUNCTION service_credentials_guard();
