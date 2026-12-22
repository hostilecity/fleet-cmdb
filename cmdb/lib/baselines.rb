# The op-works baseline of each distribution release (FR-S.7, ADR 0036 section 9), as data: config/baselines/<id>-<version>.yml.
# Checked when the server starts (config/initializers/baselines.rb): a malformed file stops it, and so does a vendor
# repository listed for a distribution it does not name.
#
# UB-AGENT-EVIDENCE reads the allow-listed vendor repositories (owner decisions 7, 10 and 13) from it, which the config
# fact manifest publishes with apt.vendor_packages. UB-DEVIATIONS (#388) adds what a host is compared with.
module Baselines
  class Invalid < StandardError; end

  DIR = Rails.root.join("config/baselines")
  # The characters the agent accepts in the file name it builds from a repository (agent/src/facts/manifest.rs).
  WORD = /\A[A-Za-z0-9][A-Za-z0-9.:-]{0,199}\z/
  PATH = %r{\A[A-Za-z0-9][A-Za-z0-9.:-]*(/[A-Za-z0-9][A-Za-z0-9.:-]*)*\z}

  Repository = Data.define(:name, :host, :path, :suite, :components) do
    # What the agent is told (config-manifest.response).
    def as_json(*) = { "host" => host, "path" => path, "suite" => suite, "components" => components }
  end
  Baseline = Data.define(:distribution, :version_id, :vendor_repositories)

  module_function

  def all = @all ||= load(DIR)

  def reset! = @all = nil

  # The vendor repositories the agent looks for, by os-release ID.
  def published_repositories
    all.group_by(&:distribution).transform_values { |baselines| baselines.flat_map(&:vendor_repositories).map(&:as_json) }
  end

  def load(dir)
    files = Dir[File.join(dir, "*.yml")].sort
    raise Invalid, "#{dir}: no baseline file" if files.empty?

    files.map { |file| read(file) }.freeze
  end

  def read(file)
    data = YAML.safe_load_file(file, permitted_classes: [], aliases: false)
    problems = []
    raise Invalid, "#{file}: must be a mapping" unless data.is_a?(Hash)

    id, version = data.values_at("distribution", "version_id")
    problems << "is not named after its distribution and version_id" unless File.basename(file, ".yml") == "#{id}-#{version}"
    problems << "is not for a release in the fleet profile" unless Ecosystems.for_os("id" => id, "version_id" => version)
    entries = data["apt"].is_a?(Hash) ? data["apt"]["vendor_repositories"] : nil
    problems << "apt.vendor_repositories must be a list of mappings" unless entries.is_a?(Array) && entries.all?(Hash)
    repositories = problems.empty? ? entries.map { |entry| repository(entry, id, problems) } : []
    raise Invalid, "#{file}: #{problems.join('; ')}" if problems.any?

    Baseline.new(distribution: id, version_id: version, vendor_repositories: repositories.freeze)
  end

  def repository(entry, distribution, problems)
    name, host, path, suite, components = entry.values_at("name", "host", "path", "suite", "components")
    label = name.presence || host.inspect
    problems << "#{label}: must have exactly name, host, path, suite and components" unless entry.keys.sort == %w[components host name path suite]
    problems << "#{label}: host, suite and components must be plain words" unless [ host, suite, *components ].all? { |word| word.is_a?(String) && word.match?(WORD) } && components.is_a?(Array) && components.any?
    problems << "#{label}: path must be a plain relative path" unless path.is_a?(String) && path.match?(PATH)
    # Docker keeps one repository per distribution, named in the path: the other one's packages are not this one's.
    others = Ecosystems::TABLE.keys.map(&:first).uniq - [ distribution ]
    problems << "#{label}: names #{(path.to_s.split('/') & others).first}, not #{distribution}" if (path.to_s.split("/") & others).any?
    Repository.new(name:, host:, path:, suite:, components:)
  end

  private_class_method :read, :repository
end
