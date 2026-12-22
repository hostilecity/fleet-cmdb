# The fleet list and host detail pages (FR-1.5, P1-D02, P1-D03), pre-registration and editing (P1-D04).
# Revoke, retire, re-enroll, and requesting fresh reports (P2-S03) are in HostActionsController.
class HostsController < ApplicationController
  include ShowsEnrollmentToken
  include HostTab
  reads_from_replica only: %i[index] # a caught-up replica when one is configured (#198)

  FIELDS = %i[name hostname tags description notes].freeze
  HISTORY_LIMIT = 25
  STATUS_HISTORY_LIMIT = 20
  AUDIT_LIMIT = 20
  UPDATE_HISTORY_LIMIT = 20
  REPORT_REQUEST_LIMIT = 10

  def index
    @fleet = FleetList.new(params.permit(:q, :tag, :status, :distribution, :baseline, :recovery, :vulns, :restarts, :terminated, :sort, :dir, :after, :before))
    @hosts = @fleet.hosts
    @tallies = FleetList.tallies(by_distribution: @fleet.distribution_only?) # the status strip, and the hosts per distribution (UB-DASH)
    @counts = @tallies.statuses
    # "Likely terminated" (#343): the rows' flag and the note under the counts, from one cutoff; nil while the flag is off.
    @terminated_after = LikelyTerminated.after
    @terminated_cutoff = LikelyTerminated.cutoff(after: @terminated_after)
    @likely_terminated = LikelyTerminated.count(cutoff: @terminated_cutoff)
    # Review of #345, S2: the warning when half of the active hosts are flagged, from the counts already read.
    @terminated_active = LikelyTerminated.active_in(@counts)
    @terminated_widespread = LikelyTerminated.widespread?(@likely_terminated, @terminated_active)
    @total = @fleet.filtered? ? @fleet.total(@tallies) : @counts.values.sum
    @tags = FleetList.tags
    @awaiting_approval = OnboardingRequest.awaiting.count
    @advisory_freshness = Advisories::Freshness.statuses
    # The compliance panel and the two compliance columns (P2-D05, owner decision Q8); only active hosts are tracked.
    @compliance = FleetCompliance.rows_for(@hosts.select { |host| host.enrollment_state == "active" })
    @compliance_totals = FleetCompliance.totals
    @rules_defined = CisRule.exists?
    # The Exposure and Work cells' honesty rules (VT-SCORES #262), read once a page.
    @signal_statuses = Signals::Freshness.statuses
    @scores = { sources: { signals: @signal_statuses, trackers: DebianTriage::Freshness.statuses, advisories: @advisory_freshness }, badges: Setting.vulnerability_badges, package_interval: ReportSchedule.intervals.fetch("packages"),
                advisories_stale: Advisories::Freshness.stale_by_profile(@advisory_freshness) }
  end

  def show
    load_host_tab # retired hosts keep their page and history
    @inventory = @host.inventory
    @history = history
    @status_events = @host.status_events.order(occurred_at: :desc, id: :desc).limit(STATUS_HISTORY_LIMIT)
    @audit_entries = AuditEntry.for_target(@host).order(occurred_at: :desc, id: :desc).limit(AUDIT_LIMIT).to_a
    @actors = audit_actors(@audit_entries)
    @report_requests = @host.report_requests.includes(:requested_by).order(requested_at: :desc, id: :desc).limit(REPORT_REQUEST_LIMIT)
    @availability = ReportRequests.availability(host: @host)
    load_update_history
  end

  # Pre-register a host for an unattended install (P1-D04, DEC-17): the host is created pending with a
  # one-time token, shown once on the response to this POST and never again.
  def new
    @host = Host.new
  end

  def create
    @host, token = Enrollment::RegisterHost.call(host_params, actor: current_operator)
    show_token(token, created: true)
  rescue ActiveRecord::RecordInvalid => e
    @host = e.record
    render :new, status: :unprocessable_content
  end

  def edit
    @host = editable_host
  end

  def update
    @host = editable_host
    @host.edit!(host_params, actor: current_operator)
    redirect_to host_path(@host), notice: "Changes saved."
  rescue ActiveRecord::RecordInvalid
    render :edit, status: :unprocessable_content
  end

  private

  def host_params = params.expect(host: FIELDS)

  def editable_host = Host.in_fleet.find(params[:id]) # retired hosts are kept as they were

  # Newest first, each with the changes from the snapshot before it.
  def history
    snapshots = @host.inventory_snapshots.order(received_at: :desc, id: :desc).limit(HISTORY_LIMIT + 1).to_a
    snapshots.first(HISTORY_LIMIT).each_with_index.map do |snapshot, i|
      previous = snapshots[i + 1]
      { snapshot:, first: previous.nil? && snapshots.size <= HISTORY_LIMIT, changes: previous ? InventoryDiff.between(previous.stable, snapshot.stable) : [] }
    end
  end

  # The host's part in each rollout, newest first, with the latest result it reported for each (P1-D09). Only rows in
  # a stage that has opened, the gate the Agents page and the offer use (Rollouts.offer_scope, #245): a host chosen for
  # a later stage, including by a prepare that was interrupted and never retried, is not part of the rollout until the
  # stage opens, and may never be. The rollout is joined on its primary key; the host's rows come from their host_id index.
  def load_update_history
    @update_history = @host.rollout_hosts.joins(:rollout).where("rollout_hosts.stage <= rollouts.current_stage")
                           .includes(rollout: :agent_release).order(created_at: :desc, id: :desc).limit(UPDATE_HISTORY_LIMIT).to_a
    @update_results = @host.agent_updates.where(rollout_id: @update_history.map(&:rollout_id)).order(:received_at, :id).index_by(&:rollout_id)
  end

  # Display names for audit actors, loaded in two queries (three when a service credential acted).
  def audit_actors(entries)
    operators = Operator.where(id: entries.select { |e| e.actor_type == "operator" }.map(&:actor_id)).index_by(&:id)
    hosts = Host.where(id: entries.select { |e| e.actor_type == "host" }.map(&:actor_id)).index_by(&:id)
    credential_ids = entries.select { |e| e.actor_type == "service_credential" }.map(&:actor_id)
    credentials = credential_ids.any? ? ServiceCredential.where(id: credential_ids).index_by(&:id) : {}
    entries.to_h do |e|
      name = case e.actor_type
      when "operator" then operators[e.actor_id]&.display_name || "A former operator"
      when "host" then hosts[e.actor_id] ? "the host" : "a host"
      when "service_credential" then credentials[e.actor_id] ? "service credential #{credentials[e.actor_id].name}" : "a service credential"
      else "the system"
      end
      [ e.id, name ]
    end
  end
end
