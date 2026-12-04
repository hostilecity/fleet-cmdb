# Operator API settings (OP-CREDS #346, ADR 0033, FR-S.6). The defaults are the owner's (2026-12-04). Environment files
# may set any of these first; tests do. Whole numbers of at least 1; anything else stops the boot.
Rails.application.configure do
  api = config.x.operator_api
  setting = lambda do |name, default|
    value = ENV.fetch(name, default.to_s)
    number = Integer(value, 10, exception: false)
    raise "#{name} must be a whole number from 1 to 100000 (got #{value.inspect})" unless number&.between?(1, 100_000)

    number
  end

  # The JSON Schemas in docs/api/operator are read at runtime; the Docker image copies them from the "api" build context.
  api.schemas_dir ||= Pathname(ENV.fetch("FLEET_OPERATOR_API_SCHEMAS_DIR") { Rails.root.join("../docs/api/operator/schemas").to_s }).expand_path

  # Per service credential, per process: reads, and the separate, lower limit on writes (OP-S02).
  api.rate_limit ||= { to: setting.("FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE", 120), within: 1.minute }
  api.write_rate_limit ||= { to: setting.("FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE", 10), within: 1.minute }
  # The most never-enrolled pending hosts one credential may have pre-registered (409 too_many_pending_hosts).
  api.max_pending_hosts ||= setting.("FLEET_OPERATOR_API_MAX_PENDING_HOSTS", 25)

  config.after_initialize do
    dir = config.x.operator_api.schemas_dir
    raise "Operator API schemas not found at #{dir}; set FLEET_OPERATOR_API_SCHEMAS_DIR" unless dir.join("v1").directory?
  end
end
