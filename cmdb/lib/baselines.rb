# The op-works baseline of each distribution release (FR-S.7, ADR 0036 section 9), as data: config/baselines/<id>-<version>.yml.
# Checked when the server starts (config/initializers/baselines.rb): a malformed file stops it, and so does a vendor
# repository listed for a distribution it does not name.
#
# The allow-listed vendor repositories (owner decisions 7, 10 and 13) are also published to the agent, with
# apt.vendor_packages in the config fact manifest (UB-AGENT-EVIDENCE). BaselineEvaluation compares a host with the rest
# (UB-DEVIATIONS). The files name the distribution's own archive hosts; HOST_SETTINGS add a deployment's mirrors.
module Baselines
  class Invalid < StandardError; end

  DIR = Rails.root.join("config/baselines")
  HOST_SETTINGS = { "ubuntu" => "FLEET_UBUNTU_APT_HOSTS", "debian" => "FLEET_DEBIAN_APT_HOSTS" }.freeze
  # The characters the agent accepts in the file name it builds from a repository (agent/src/facts/manifest.rs).
  WORD = /\A[A-Za-z0-9][A-Za-z0-9.:-]{0,199}\z/
  PATH = %r{\A[A-Za-z0-9][A-Za-z0-9.:-]*(/[A-Za-z0-9][A-Za-z0-9.:-]*)*\z}

  # Package sources a host may have: any of the hosts with any of the suites, and of the components.
  Sources = Data.define(:hosts, :suites, :components) do
    # Of the components of one source, those not allowed; nil when the host or the suite is not.
    def outside(host, suite, given) = hosts.include?(host) && suites.include?(suite) ? given - components : nil
  end
  Repository = Data.define(:name, :host, :path, :suite, :components) do
    # What the agent is told (config-manifest.response).
    def as_json(*) = { "host" => host, "path" => path, "suite" => suite, "components" => components }
    def sources = Sources.new(hosts: [ host ], suites: [ suite ], components:)
  end
  Pro = Data.define(:services, :sources)

  # What a host's own distribution is held to. An item a file does not name is nil, and no host of its is checked for it.
  ITEMS = %w[hwe_kernel livepatch auto_updates needrestart_mode snaps].freeze
  FLAGS = { "hwe_kernel" => false, "livepatch" => false, "auto_updates" => true, "snaps" => false }.freeze
  MODES = %w[a i l].freeze
  Baseline = Data.define(:distribution, :version_id, :archive, :vendor_repositories, :pro, *ITEMS.map(&:to_sym))

  module_function

  def all = @all ||= load(DIR)

  def reset! = @all = nil

  # The baseline of the release an os-release names ({ "id", "version_id" }), or nil outside the fleet profile.
  def for_os(os)
    return nil unless Ecosystems.for_os(os)

    all.find { |baseline| [ baseline.distribution, baseline.version_id ] == [ os["id"].downcase, os["version_id"] ] }
  end

  # The vendor repositories the agent looks for, by os-release ID.
  def published_repositories
    all.group_by(&:distribution).transform_values { |baselines| baselines.flat_map(&:vendor_repositories).map(&:as_json) }
  end

  def load(dir, env: ENV)
    files = Dir[File.join(dir, "*.yml")].sort
    raise Invalid, "#{dir}: no baseline file" if files.empty?

    files.map { |file| read(file, env) }.freeze
  end

  def read(file, env)
    data = YAML.safe_load_file(file, permitted_classes: [], aliases: false)
    problems = []
    raise Invalid, "#{file}: must be a mapping" unless data.is_a?(Hash)

    id, version = data.values_at("distribution", "version_id")
    problems << "is not named after its distribution and version_id" unless File.basename(file, ".yml") == "#{id}-#{version}"
    problems << "is not for a release in the fleet profile" unless Ecosystems.for_os("id" => id, "version_id" => version)
    apt = data["apt"].is_a?(Hash) ? data["apt"] : {}
    entries = apt["vendor_repositories"]
    problems << "apt.vendor_repositories must be a list of mappings" unless entries.is_a?(Array) && entries.all?(Hash)
    archive = sources(apt, "apt", problems)
    pro = pro(data["pro"], problems) if data.key?("pro")
    items(data, problems)
    unknown = data.keys - %w[distribution version_id apt pro] - ITEMS
    problems << "has unknown items: #{unknown.join(', ')}" if unknown.any?
    repositories = problems.empty? ? entries.map { |entry| repository(entry, id, problems) } : []
    raise Invalid, "#{file}: #{problems.join('; ')}" if problems.any?

    archive = archive.with(hosts: archive.hosts | mirrors(id, env))
    Baseline.new(distribution: id, version_id: version, archive:, vendor_repositories: repositories.freeze, pro:, **ITEMS.to_h { |item| [ item.to_sym, data[item] ] })
  end

  # The mirrors HOST_SETTINGS adds for a distribution, separated by commas; none when it is not set.
  def mirrors(distribution, env)
    setting = HOST_SETTINGS.fetch(distribution)
    value = env[setting].presence or return []

    hosts = value.split(",").map { |host| host.strip.downcase }
    raise Invalid, "#{setting} must be host names separated by commas, such as mirror.example.lan (got #{value.inspect})" unless words?(hosts)

    hosts
  end

  def words?(list) = list.is_a?(Array) && list.any? && list.all? { |word| word.is_a?(String) && word.match?(WORD) }

  def sources(data, label, problems)
    lists = data.values_at("hosts", "suites", "components")
    problems << "#{label} must list hosts, suites and components, each a plain word" unless lists.all? { |list| words?(list) }
    Sources.new(*lists)
  end

  def pro(data, problems)
    data = {} unless data.is_a?(Hash)
    problems << "pro must list services, each a plain word" unless words?(data["services"])
    Pro.new(services: data["services"], sources: sources(data, "pro", problems))
  end

  # Each item holds what the evaluation knows how to check, so a file cannot ask for something nothing compares.
  def items(data, problems)
    FLAGS.each { |item, value| problems << "#{item} must be #{value}" if data.key?(item) && data[item] != value }
    problems << "needrestart_mode must be one of #{MODES.join(', ')}" if data.key?("needrestart_mode") && !MODES.include?(data["needrestart_mode"])
  end

  def repository(entry, distribution, problems)
    name, host, path, suite, components = entry.values_at("name", "host", "path", "suite", "components")
    label = name.presence || host.inspect
    problems << "#{label}: must have exactly name, host, path, suite and components" unless entry.keys.sort == %w[components host name path suite]
    problems << "#{label}: host, suite and components must be plain words" unless words?([ host, suite ]) && words?(components)
    problems << "#{label}: path must be a plain relative path" unless path.is_a?(String) && path.match?(PATH)
    # Docker keeps one repository per distribution, named in the path: the other one's packages are not this one's.
    others = Ecosystems::TABLE.keys.map(&:first).uniq - [ distribution ]
    problems << "#{label}: names #{(path.to_s.split('/') & others).first}, not #{distribution}" if (path.to_s.split("/") & others).any?
    Repository.new(name:, host:, path:, suite:, components:)
  end

  private_class_method :read, :mirrors, :words?, :sources, :pro, :items, :repository
end
