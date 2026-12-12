# A host's distribution as the operator API reads it (UB-API #405, owner decision 9 of ADR 0036, 2026-12-07; FR-S.6,
# FR-S.7): the latest inventory's os-release `ID` and `VERSION_ID`, self-reported like every agent fact (threat model
# U6), and whether that pair is exactly a row of the fleet profile's table (Ecosystems::TABLE, compared as HostContext
# compares it: Ecosystems.for_os). It says only what is known of the host's current machine:
# - nil before the host's first inventory: nothing is known, so nothing is claimed;
# - nil when the inventory predates the host's newest agent credential: once a re-enrollment is redeemed, the inventory
#   is the previous machine's until the rebuilt one reports (review of #427, B1);
# - nil while the host is pending (a re-enrollment started, its token not yet redeemed): its identity is being handed
#   over, so the old machine's facts are not presented as the host's;
# - id or version_id nil when the inventory did not carry it (os-release unreadable), and then never in the profile;
# - never pretty_name, the kernel, the matching profile, or anything about Ubuntu Pro (ADR 0036 Amendment 1): a Pro
#   host reads as any host of its release, and the read stays as narrow as ADR 0033 made it.
# A revoked or retired host keeps what its last machine reported: it no longer reports, and its state says so.
#
# Read in the statement that already loads the host (or the page of hosts, or the compliance read's host rows), through
# a probe of the inventory's unique host_id index and of agent_credentials' host_id index (one credential per
# enrollment), so no read gains a statement at any fleet size. The select lists are fixed strings, never built by
# interpolation; spec/requests/api/operator/distribution_spec.rb checks that the two say the same.
module HostDistribution
  ALIASES = %w[distribution_current distribution_id distribution_version_id].freeze

  # For the host reads (scope): over host_inventories, joined to hosts. An inventory is current unless a credential was
  # created after it was received.
  SELECT_SQL = "(host_inventories.host_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM agent_credentials distribution_credentials " \
               "WHERE distribution_credentials.host_id = host_inventories.host_id " \
               "AND distribution_credentials.created_at > host_inventories.received_at)) AS distribution_current, " \
               "host_inventories.stable -> 'os' ->> 'id' AS distribution_id, " \
               "host_inventories.stable -> 'os' ->> 'version_id' AS distribution_version_id"

  # For HostComplianceRead::HOST_SQL: the same three values over its host_inventories row, aliased i.
  COMPLIANCE_SQL = "(i.host_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM agent_credentials distribution_credentials " \
                   "WHERE distribution_credentials.host_id = i.host_id " \
                   "AND distribution_credentials.created_at > i.received_at)), " \
                   "i.stable -> 'os' ->> 'id', " \
                   "i.stable -> 'os' ->> 'version_id'"

  # Hosts with the three values as extra attributes (of), for the operator API's host reads.
  def self.scope(relation) = relation.left_joins(:inventory).select(Host.arel_table[Arel.star], Arel.sql(SELECT_SQL))

  # The three values of a host loaded through scope (before a reload drops them).
  def self.facts(host) = host.attributes.values_at(*ALIASES)

  # The field for a host loaded through scope, in its current state.
  def self.of(host) = build(*facts(host), enrollment_state: host.enrollment_state)

  # The field from the three values and the host's state: nil without a current inventory, or while pending.
  def self.build(current, id, version_id, enrollment_state:)
    return nil unless current && enrollment_state != "pending"

    { "id" => id, "version_id" => version_id, "in_fleet_profile" => !Ecosystems.for_os("id" => id, "version_id" => version_id).nil? }
  end

  # Whether, as far as the server knows, the host is outside the fleet profile: the field is null or not in the profile.
  # The compliance read's distribution_not_in_profile caveat (ADR 0036 once-over default 1; UB-DEVIATIONS #388).
  def self.outside_profile?(field) = field.nil? || !field["in_fleet_profile"]
end
