# What vulnerability matching needs to know about a host before looking at its packages (P2-S11, DEC-01,
# DEC-11): its ecosystem, from the inventory's os, and whether it can be matched at all. Loaded for many hosts in
# a fixed number of queries.
class HostContext
  REASONS = {
    HostEvidence::REASON => HostEvidence::DETAIL,
    "no_inventory" => "The host has not reported its inventory, so its distribution is not known.",
    "unmapped_distribution" => "%s is not in the fleet profile (DEC-01), so no advisory data applies to it.",
    "no_package_report" => "The host has not reported its packages.",
    "unsupported_package_manager" => "The host's package manager is not supported: %s",
    "unreadable_packages" => "The host's package database could not be read, so its packages are not matched: %s",
    "no_advisory_data" => "No advisory data has been imported for %s."
  }.freeze

  # kernel_version: the running kernel release the inventory reports (`uname -r`), or nil; the triage's kernel rules
  # read it (VT-BUCKETS #259, VulnerabilityTriage::HostFacts).
  attr_reader :host_id, :ecosystem, :reason, :detail, :kernel_version

  # The ecosystems some successful import had data for. A profile is covered once its verdicts ecosystem is among them
  # (Ecosystems.primary, ADR 0036 section 3): a Pro ecosystem with no records yet means only that no Pro fix is known.
  def self.ecosystems_with_data
    AdvisoryImport.succeeded.from("advisory_imports, unnest(advisory_imports.ecosystems) AS ecosystem").distinct.pluck("ecosystem").to_set
  end

  # One HostContext per id, in id order. The Ubuntu Pro evidence comes with the inventory (ProEvidence, UB-PRO).
  def self.load(ids, with_data: ecosystems_with_data)
    # superseded: a re-enrolled host's previous machine's reports (HostEvidence, #430), in the statement that reads the inventory.
    inventories = HostInventory.where(host_id: ids).joins(:host).joins("LEFT JOIN host_package_sets ON host_package_sets.host_id = hosts.id").joins(ProEvidence::JOIN)
                               .pluck(:host_id, Arel.sql("host_inventories.stable -> 'os'"), Arel.sql("host_inventories.stable ->> 'kernel_version'"),
                                      Arel.sql(ProEvidence::COLUMN), Arel.sql(HostEvidence::VULNERABILITIES))
                               .to_h { |id, *rest| [ id, rest ] }
    sets = HostPackageSet.where(host_id: ids).pluck(:host_id, :manager, :unsupported_reason).to_h { |id, *rest| [ id, rest ] }
    ids.map do |id|
      os, kernel_version, pro, superseded = inventories[id]
      new(id, inventories.key?(id), os, kernel_version, pro, sets[id], with_data, superseded: superseded || false)
    end
  end

  def initialize(host_id, inventoried, os, kernel_version, pro, package_set, with_data, superseded: false)
    @host_id = host_id
    @kernel_version = kernel_version
    standard = Ecosystems.for_os(os)
    @ecosystem = standard && ProEvidence.from_row(pro).profile(standard)
    manager, unsupported_reason = package_set
    @reason, argument =
      if superseded then [ HostEvidence::REASON ]
      elsif !inventoried then [ "no_inventory" ]
      elsif @ecosystem.nil? then [ "unmapped_distribution", os_name(os) ]
      elsif package_set.nil? then [ "no_package_report" ]
      elsif manager == "unsupported" then [ "unsupported_package_manager", unsupported_reason ]
      elsif manager == "unreadable" then [ "unreadable_packages", unsupported_reason ]
      elsif !with_data.include?(Ecosystems.primary(@ecosystem)) then [ "no_advisory_data", standard ]
      end
    @detail = @reason && format(REASONS.fetch(@reason), argument).truncate(512)
  end

  def evaluable? = reason.nil?

  private

  def os_name(os)
    return "An unknown distribution" unless os.is_a?(Hash)

    [ os["id"], os["version_id"] ].compact.join(" ").presence || "An unknown distribution"
  end
end
