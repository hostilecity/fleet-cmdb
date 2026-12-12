# A host's distribution as the operator API reads it (UB-API #405, owner decision 9 of ADR 0036, 2026-12-07; FR-S.6,
# FR-S.7): the latest inventory's os-release `ID` and `VERSION_ID`, self-reported like every agent fact (threat model
# U6), and whether that pair is exactly a row of the fleet profile's table (Ecosystems::TABLE, compared as HostContext
# compares it: Ecosystems.for_os). It says only what is known:
# - nil before the host's first inventory: nothing is known, so nothing is claimed;
# - id or version_id nil when the inventory did not carry it (os-release unreadable), and then never in the profile;
# - never pretty_name, the kernel, the matching profile, or anything about Ubuntu Pro (ADR 0036 Amendment 1): a Pro
#   host reads as any host of its release, and the read stays as narrow as ADR 0033 made it.
#
# Read in the statement that already loads the host (or the page of hosts, or the compliance read's host rows), through
# a probe of the inventory's unique host_id index, so no read gains a statement at any fleet size.
module HostDistribution
  # The three values, as SQL over an inventory row: whether there is one, then os.id and os.version_id. ->> on a missing
  # key, a JSON null, or a missing os gives NULL.
  def self.columns(table) = [ "#{table}.host_id IS NOT NULL", "#{table}.stable -> 'os' ->> 'id'", "#{table}.stable -> 'os' ->> 'version_id'" ]

  ALIASES = %w[distribution_inventoried distribution_id distribution_version_id].freeze
  # columns("host_inventories") under ALIASES, as a fixed string (a spec checks they agree).
  SELECT_SQL = "host_inventories.host_id IS NOT NULL AS distribution_inventoried, host_inventories.stable -> 'os' ->> 'id' AS distribution_id, " \
               "host_inventories.stable -> 'os' ->> 'version_id' AS distribution_version_id"

  # Hosts with the three values as extra attributes (of), for the operator API's host reads.
  def self.scope(relation) = relation.left_joins(:inventory).select(Host.arel_table[Arel.star], Arel.sql(SELECT_SQL))

  # The field for a host loaded through scope.
  def self.of(host) = build(*host.attributes.values_at(*ALIASES))

  # The field from the three values: nil without an inventory.
  def self.build(inventoried, id, version_id)
    return nil unless inventoried

    { "id" => id, "version_id" => version_id, "in_fleet_profile" => !Ecosystems.for_os("id" => id, "version_id" => version_id).nil? }
  end
end
