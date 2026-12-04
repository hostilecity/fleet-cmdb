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
# (FleetRisk.due_counts), at most one read per part (suspended, then by last day), and the hosts and advisories of the
# page. Each part reads at most a page and one more:
# - Suspended: the active hosts whose summaries count a suspended decision due, or have not counted them yet after the
#   upgrade (the partial index host_compliance_summaries_decisions_due, by name), in order, forward or back; for each,
#   its suspended decisions newest first in both directions (index_finding_decisions_suspended), stopping once it has
#   found as many due as its summary counts. So it reads about a page of hosts and their newest suspended decisions,
#   never the fleet or a host's older suspended history (review of #339, S2), except on the boundary's own host: going
#   forward it is read on past the boundary, looking for one more due than are left, so down its older history (one host a
#   page; 8.46 ms at 2,000 old suspensions, re-check of #339). A host whose summary has not counted them
#   yet (after the upgrade) is read down its whole suspended history, until its recount.
# - By last day: index_finding_decisions_due_expiry (expires_on, id) on the active decisions, a range read in order.
#
# Cursors carry the page boundary itself, so changing the boundary decision (a new last day from "Change or end") or
# renaming its host never moves the boundary, so no decision is skipped (review of #339, S1). A decision whose own keys
# change moves in the list: after a rename, that host's decisions come again under its new name.
# - "expiry-YYYY-MM-DD-ID": the decision's last day and id;
# - "suspended-USEC-HOST-ID-NAME": when it was suspended (microseconds since the epoch, UTC), its host's id, its id,
#   and its host's name key, Base64 URL-safe without padding.
# A cursor that does not parse, or names a part the kind filter does not show, starts at the first page and says so.
class FleetDecisionsDue
  PER_PAGE = 50
  KINDS = %w[suspended lapsed ending].freeze
  ID = /[1-9]\d{0,17}/ # a positive bigint, without leading zeros
  EXPIRY_CURSOR = /\Aexpiry-(\d{4}-\d{2}-\d{2})-(#{ID})\z/
  # A host name is at most 100 characters, so its name key at most 400 bytes and 534 in Base64.
  SUSPENDED_CURSOR = /\Asuspended-(\d{1,18})-(#{ID})-(#{ID})-([A-Za-z0-9_-]{1,540})\z/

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
  # A page boundary: its part, and the keys the part orders by (the binds of its SQL).
  Cursor = Data.define(:part, :keys) do
    def self.parse(value)
      if (m = EXPIRY_CURSOR.match(value))
        new(part: "expiry", keys: { expires_on: Date.strptime(m[1], "%Y-%m-%d"), id: m[2].to_i })
      elsif (m = SUSPENDED_CURSOR.match(value))
        name_key = Base64.urlsafe_decode64(m[4]).force_encoding(Encoding::UTF_8)
        return nil unless name_key.valid_encoding? && !name_key.include?("\0")

        new(part: "suspended", keys: { ended_at: Time.at(Rational(m[1].to_i, 1_000_000)).utc, host_id: m[2].to_i, id: m[3].to_i, name_key: })
      end
    rescue ArgumentError, Date::Error
      nil
    end

    # The cursor after (or before) a decision of the list, read from its row as the page read it.
    def self.param(decision)
      if decision.due_part == "suspended"
        usec = (decision.ended_at.to_r * 1_000_000).to_i
        "suspended-#{usec}-#{decision.host_id}-#{decision.id}-#{Base64.urlsafe_encode64(decision.host_name_key, padding: false)}"
      else
        "expiry-#{decision.expires_on.iso8601}-#{decision.id}"
      end
    end
  end

  # The hosts the suspended part reads: as host_compliance_summaries_decisions_due's predicate.
  DUE_HOSTS = "s.enrollment_state = 'active' AND (s.vuln_decisions_suspended > 0 OR s.vuln_decisions_suspended IS NULL)".freeze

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

    parsed = (@before || @after) && Cursor.parse(@before || @after)
    @cursor = parsed&.part.in?(parts) ? parsed : nil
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

  # The suspended part, forward or back from the boundary. Each host's decisions are read newest first in both
  # directions (index_finding_decisions_suspended) and stop at its summary's count; going forward also at :limit, the
  # nearest ones being the newest. Only the hosts' order and the outer order flip going back.
  def suspended_sql(boundary, reverse:)
    hosts, decisions = reverse ? %w[DESC ASC] : %w[ASC DESC]
    past = boundary && "AND (s.name_key, s.host_id) #{reverse ? '<=' : '>='} (:name_key, :host_id)"
    within = boundary && "AND (s.host_id <> :host_id OR (d.ended_at, d.id) #{reverse ? '>' : '<'} (:ended_at, :id))"
    per_host = reverse ? "s.vuln_decisions_suspended" : "LEAST(:limit, s.vuln_decisions_suspended)" # NULL: no limit, or :limit
    sql = <<~SQL.squish
      SELECT 'suspended' AS due_part, s.name_key AS host_name_key, d.* FROM host_compliance_summaries s
        CROSS JOIN LATERAL (SELECT d.* FROM finding_decisions d WHERE d.host_id = s.host_id AND #{FleetRisk::SUSPENDED_DUE} #{within}
                             ORDER BY d.ended_at DESC, d.id DESC LIMIT #{per_host}) d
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

  def param(decision) = Cursor.param(decision)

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
