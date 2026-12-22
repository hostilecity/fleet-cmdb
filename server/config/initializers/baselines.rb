# The op-works baselines (config/baselines/, ADR 0036 section 9) and the fact manifest that publishes their vendor
# repositories are read when the server starts, so a mistake stops the boot rather than hiding vendor packages.
Rails.application.config.after_initialize do
  Baselines.all
  ConfigManifest.current
end
