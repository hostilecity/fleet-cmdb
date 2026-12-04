# The fleet-wide list of decisions due (#329, owner decision 2026-12-03; VT-RISK-PAGE's follow-up), linked from the Risk
# page's "Decisions due" panel: every decision due on the active hosts, with its host, advisory, why it is due, and a
# link to the host's decision form, in keyset pages of PER_PAGE with Previous and Next.
#
# What it lists are the decisions the panel lists (FleetRisk, the same conditions and counts):
# - suspended: the latest decision of a host and advisory, suspended, while the host still has an open finding of the
#   advisory and none in Needs attention (in Needs attention, the summaries count it as undecided);
# - lapsed: active, past its last day (the hourly job has not ended it yet);
# - ending: active, ending within FindingDecisions::EXPIRING_WITHIN days.
# The Needs attention advisories with no decision in force (the summaries' vuln_attention_undecided, suspended ones in
# Needs attention included) are counted and linked to the fleet list, not listed: listing them reads each host's
# findings, which no index reaches by host and bucket (decided conservatively, for the owner).
#
# Order: suspended first, by host name, each host's newest first; then the active decisions by last day (so past their
# last day, then ending), soonest first. A kind filter shows one kind alone.
#
# A fixed number of statements a page, whatever the fleet size (ADR 0026): the summaries' sums, the decisions' counts
# (FleetRisk.due_counts), the cursor's row, at most one read per part (suspended, then by last day), and the hosts and
# advisories of the page. Each part reads at most a page and one more:
# - Suspended: the active hosts whose summaries count a suspended decision due, or have not counted them yet after the
#   upgrade (the partial index host_compliance_summaries_decisions_due, by name), in order; for each, its suspended
#   decisions newest first (index_finding_decisions_suspended), at most as many as its summary counts. So it reads about
#   a page of hosts and their suspended decisions, never the fleet or its suspended history.
# - By last day: index_finding_decisions_due_expiry (expires_on, id) on the active decisions, a range read in order.
#
# Cursors name a decision and its part ("suspended-ID", "expiry-ID"); the boundary is that decision's keys as they are
# now, read in one statement. A cursor that does not parse, names no such decision, or names a part the kind filter
# does not show starts at the first page and says so.
class FleetDecisionsDue
  PER_PAGE = 50
  KINDS = %w[suspended lapsed ending].freeze
  CURSOR_FORMAT = /\A(suspended|expiry)-([1-9]\d{0,17})\z/

  # The active hosts' summaries, summed: hosts, evaluated now, undecided advisories, suspended decisions due, and the
  # hosts whose summaries have not counted their suspended decisions yet (the upgrade's recount, #263).
  Totals = Data.define(:hosts, :evaluated, :undecided, :suspended_due, :suspended_uncounted) do
    def not_evaluated = hosts - evaluated
  end
  TOTALS = <<~SQL.squish.freeze
    SELECT count(*), count(*) FILTER (WHERE vuln_evaluated), COALESCE(sum(vuln_attention_undecided), 0),
           COALESCE(sum(vuln_decisions_suspended), 0), count(*) FILTER (WHERE vuln_decisions_suspended IS NULL)
      FROM host_compliance_summaries WHERE enrollment_state = 'active'
  SQL

  Page = Data.define(:items, :previous, :next)
  Cursor = Data.define(:part, :id, :keys)

  # The hosts the suspended part reads: as host_compliance_summaries_decisions_due's predicate.
  DUE_HOSTS = "s.enrollment_state = 'active' AND (s.vuln_decisions_suspended > 0 OR s.vuln_decisions_suspended IS NULL)".freeze
  CURSOR_SUSPENDED = <<~SQL.squish.freeze
    SELECT d.id, d.host_id, d.ended_at, s.name_key FROM finding_decisions d JOIN host_compliance_summaries s ON s.host_id = d.host_id
     WHERE d.id = :id AND d.ended_why = 'suspended'
  SQL
  CURSOR_EXPIRY = "SELECT d.id, d.expires_on FROM finding_decisions d WHERE d.id = :id".freeze

  attr_reader :kind, :today

  def initialize(params = {}, today: Date.current)
    @kind = params[:kind].in?(KINDS) ? params[:kind] : nil
    @today = today
    @before = params[:before].presence&.to_s
    @after = params[:after].presence&.to_s unless @before
  end

  def totals
    @totals ||= Totals.new(*ApplicationRecord.connection.select_rows(TOTALS).first.map(&:to_i))
  end

  # FleetRisk::DueCounts, as the Risk page's panel counts them.
  def counts
    @counts ||= FleetRisk.due_counts(undecided: totals.undecided, suspended_due: totals.suspended_due, uncounted: uncounted?, today:)
  end

  # The decisions due a kind lists (all three when no kind is chosen).
  def listed(kind = @kind) = kind ? counts.public_send(kind) : counts.suspended + counts.lapsed + counts.ending

  # Whether some active host's summary has not counted its suspended decisions yet (after the upgrade, until its recount).
  def uncounted? = totals.suspended_uncounted.positive?

  # Whether a cursor parameter was given but names no position this list has: the page then starts at the first.
  def invalid_cursor? = (@before || @after).present? && cursor.nil?

  # Whether the page was asked for by a valid cursor, so an empty page means its decisions were decided meanwhile.
  def cursor? = !cursor.nil?

  # The filters for links that keep them.
  def filter_params = { kind: }.compact

  # The page: FleetRisk::Due items, and the cursor parameters of the neighbouring pages, or nil.
  def page
    @page ||= if cursor && @before
      backward
    elsif cursor
      forward(cursor)
    else
      forward(nil)
    end
  end

  private

  # The parts the kind shows, in list order, each only when it has a decision due.
  def parts
    @parts ||= [ ("suspended" if kind.in?([ nil, "suspended" ]) && counts.suspended.positive?),
                 ("expiry" if kind != "suspended" && (kind ? listed : counts.lapsed + counts.ending).positive?) ].compact
  end

  # The last days the expiry part reads, for the kind: [from (or nil), to].
  def expiry_range
    soon = today + FindingDecisions::EXPIRING_WITHIN
    case kind
    when "lapsed" then [ nil, today - 1 ]
    when "ending" then [ today, soon ]
    else [ nil, soon ]
    end
  end

  def cursor
    return @cursor if defined?(@cursor)

    match = CURSOR_FORMAT.match(@before || @after)
    @cursor = match && match[1].in?(parts) ? lookup(match[1], match[2].to_i) : nil
  end

  def lookup(part, id)
    sql = ApplicationRecord.sanitize_sql_array([ part == "suspended" ? CURSOR_SUSPENDED : CURSOR_EXPIRY, { id: } ])
    row = ApplicationRecord.connection.select_all(sql).first or return nil
    Cursor.new(part:, id:, keys: row.symbolize_keys)
  end

  # Forward from the cursor (or the first page): the cursor's part past it, then the later parts from their start, until
  # a page and one more are read.
  def forward(from)
    order = from ? parts.drop(parts.index(from.part)) : parts
    rows = read(order, from, reverse: false)
    items = rows.first(PER_PAGE)
    Page.new(items: due(items), previous: (from && items.any? ? param(items.first) : nil), next: (rows.size > PER_PAGE ? param(items.last) : nil))
  end

  # Back from the cursor: its part before it, then the earlier parts from their end. From the second page, or when the
  # decisions before it went, that is the first page.
  def backward
    order = parts.take(parts.index(cursor.part) + 1).reverse
    rows = read(order, cursor, reverse: true)
    return forward(nil) if rows.size <= PER_PAGE

    items = rows.first(PER_PAGE).reverse
    Page.new(items: due(items), previous: param(items.first), next: param(items.last))
  end

  # Reads the parts in order, the first past the cursor, until PER_PAGE + 1 rows: one statement a part read.
  def read(order, from, reverse:)
    order.each_with_index.each_with_object([]) do |(part, i), rows|
      break rows if rows.size > PER_PAGE

      boundary = i.zero? ? from : nil
      sql, binds = part == "suspended" ? suspended_sql(boundary, reverse:) : expiry_sql(boundary, reverse:)
      rows.concat(FindingDecision.find_by_sql([ sql, binds.merge(limit: PER_PAGE + 1 - rows.size) ]))
    end
  end

  def suspended_sql(boundary, reverse:)
    hosts, decisions = reverse ? %w[DESC ASC] : %w[ASC DESC]
    past = boundary && <<~SQL.squish
      AND (s.name_key, s.host_id) #{reverse ? '<=' : '>='} (:name_key, :host_id)
    SQL
    within = boundary && "AND (s.host_id <> :host_id OR (d.ended_at, d.id) #{reverse ? '>' : '<'} (:ended_at, :id))"
    sql = <<~SQL.squish
      SELECT 'suspended' AS due_part, d.* FROM host_compliance_summaries s
        CROSS JOIN LATERAL (SELECT d.* FROM finding_decisions d WHERE d.host_id = s.host_id AND #{FleetRisk::SUSPENDED_DUE} #{within}
                             ORDER BY d.ended_at #{decisions}, d.id #{decisions} LIMIT LEAST(:limit, s.vuln_decisions_suspended)) d
       WHERE #{DUE_HOSTS} #{past}
       ORDER BY s.name_key #{hosts}, s.host_id #{hosts}, d.ended_at #{decisions}, d.id #{decisions} LIMIT :limit
    SQL
    [ sql, { attention: VulnerabilityTriage::BUCKETS.fetch("attention"), **(boundary&.keys || {}) } ]
  end

  def expiry_sql(boundary, reverse:)
    order = reverse ? "DESC" : "ASC"
    from, to = expiry_range
    sql = <<~SQL.squish
      SELECT 'expiry' AS due_part, d.* FROM finding_decisions d #{FleetRisk::ON_ACTIVE_HOST}
       WHERE d.ended_at IS NULL AND d.expires_on <= :to #{'AND d.expires_on >= :from' if from}
             #{"AND (d.expires_on, d.id) #{reverse ? '<' : '>'} (:expires_on, :id)" if boundary}
       ORDER BY d.expires_on #{order}, d.id #{order} LIMIT :limit
    SQL
    [ sql, { from:, to:, **(boundary&.keys || {}) } ]
  end

  def param(decision) = "#{decision.due_part}-#{decision.id}"

  # The page's decisions as FleetRisk::Due, with their hosts and advisories (two statements).
  def due(decisions)
    ActiveRecord::Associations::Preloader.new(records: decisions, associations: %i[host advisory]).call
    decisions.map do |decision|
      why = if decision.due_part == "suspended" then "suspended"
      elsif decision.expires_on < today then "lapsed"
      else "ending"
      end
      FleetRisk::Due.new(why:, decision:)
    end
  end
end
