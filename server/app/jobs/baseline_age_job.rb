# A host whose config report is over 3 days old (ProEvidence::FRESH) is not known to match its baseline any more (UB-DEVIATIONS #388): "missing or old
# evidence is unknown". The host page and the operator API see it from the clock; this stores it for the fleet list's
# Baseline filter, hourly (config/recurring.yml). The host's next report sets its state again. It reads the partial index
# index_host_configs_matching_by_age, so a run costs the hosts that went quiet, not the fleet, in batches of BATCH_SIZE,
# skipping rows a report holds.
class BaselineAgeJob < ApplicationJob
  queue_as :default

  BATCH_SIZE = 1_000
  DATED = BaselineEvaluation.dated_sql("host_configs").freeze

  def perform(now: Time.current)
    cutoff = now - ProEvidence::FRESH
    matching = HostConfig.where(baseline_state: BaselineEvaluation::STATES[:matches]).where("#{DATED} <= ?", cutoff)
    aged = 0
    loop do
      changed = HostConfig.transaction do
        ids = matching.order(Arel.sql(DATED)).limit(BATCH_SIZE).lock("FOR UPDATE SKIP LOCKED").pluck(:id)
        HostConfig.where(id: ids).update_all(baseline_state: BaselineEvaluation::STATES[:unknown])
      end
      aged += changed
      break if changed < BATCH_SIZE
    end
    FleetBroadcast.refresh if aged.positive?
    aged
  end
end
