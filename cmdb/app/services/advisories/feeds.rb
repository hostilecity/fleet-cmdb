module Advisories
  # The advisory feeds this server refreshes (UB-OSV, ADR 0036 section 4): Debian's OSV archive and Canonical's Ubuntu
  # OSV archive. Each has its own URL, download limit, reader, schedule (Ubuntu's runs 10 minutes after Debian's),
  # imports, freshness, failure counts, held-back notice and manual refresh cool-down; both import under the one import
  # lock (Advisories::Import::LOCK_KEY), so they never overlap. A feed's ecosystems are those the profiles of that feed
  # read (Ecosystems::PROFILES "feed"), and an import of one feed keeps only its own: a Ubuntu import never changes a
  # Debian advisory, nor the reverse.
  module Feeds
    # key: "debian" or "ubuntu". name: what the dashboard calls it. setting: the URL's environment variable. url: nil
    # when turned off. time_limit: seconds the import may take once the lock is held, or nil for none. recurring: its
    # entry in config/recurring.yml. attribution: the licence line Data sources shows, or nil.
    Info = Data.define(:key, :name, :title, :setting, :url, :token, :max_bytes, :accept, :suffix, :redirect_hosts, :time_limit,
                       :recurring, :attribution) do
      def configured? = !url.nil?

      def ecosystems = Feeds.ecosystems(key)

      # The downloader for this feed.
      # Debian's keeps the words its messages always had ("the advisory feed at ...").
      def downloader = Feed.new(url:, token:, max_bytes:, label: key == "debian" ? "advisory feed" : "#{name} advisory feed", accept:, suffix:,
                                redirect_hosts:, redirect_setting: nil)

      def source = configured? ? downloader.source : nil
    end

    KEYS = Ecosystems::FEEDS
    # Canonical's attribution for its Ubuntu Security Notices data (UB-SPIKE, CC BY-SA 4.0).
    UBUNTU_ATTRIBUTION = "Ubuntu Security Notices data © Canonical Ltd., CC BY-SA 4.0".freeze
    UBUNTU_TIME_LIMIT = 30.minutes.to_i

    module_function

    def for(key)
      config = Advisories.config
      case key.to_s
      when "debian"
        Info.new(key: "debian", name: "Debian", title: "Debian advisories (OSV)", setting: "FLEET_ADVISORY_FEED_URL", url: config.feed_url,
                 token: config.feed_token, max_bytes: config.max_download_bytes, accept: "application/zip, application/octet-stream",
                 suffix: ".zip", redirect_hosts: nil, time_limit: nil, recurring: "advisory_feed_refresh", attribution: nil)
      when "ubuntu"
        # No redirect to another host is followed (decision 8): the egress allowlist names security-metadata.canonical.com only.
        Info.new(key: "ubuntu", name: "Ubuntu", title: "Ubuntu advisories (Canonical OSV)", setting: "FLEET_UBUNTU_ADVISORY_FEED_URL",
                 url: config.ubuntu_feed_url, token: nil, max_bytes: config.ubuntu_max_download_bytes,
                 accept: "application/x-xz, application/octet-stream", suffix: ".tar.xz", redirect_hosts: [], time_limit: UBUNTU_TIME_LIMIT,
                 recurring: "ubuntu_advisory_feed_refresh", attribution: UBUNTU_ATTRIBUTION)
      else raise ArgumentError, "unknown advisory feed #{key.inspect}"
      end
    end

    def all = KEYS.map { |key| self.for(key) }

    def key?(key) = KEYS.include?(key.to_s)

    # The ecosystems a feed's profiles read: "debian" => Debian:13, 14, 15; "ubuntu" => Ubuntu:26.04:LTS, Ubuntu:Pro:26.04:LTS.
    def ecosystems(key)
      Ecosystems::PROFILES.values.select { |row| row["feed"] == key.to_s }.flat_map { |row| row["reads"].keys }.uniq
    end

    # The feed an OSV ecosystem's data comes from, or nil for one no profile reads.
    def feed_of(ecosystem) = Ecosystems::PROFILES.values.find { |row| row["reads"].key?(ecosystem) }&.fetch("feed")

    # The reader for an archive of this feed: the bounded tar.xz reader for an xz file (Ubuntu's archive), with the
    # feed's download limit as its compressed cap; otherwise Advisories::Reader (a .json file, a directory or a zip).
    def reader(info, path, name: nil)
      if File.file?(path) && TarXzReader.xz?(path)
        TarXzReader.new(path, name:, max_archive_bytes: info.max_bytes, ecosystems: info.ecosystems)
      else
        Reader.new(path, name:, max_archive_bytes: info.max_bytes, ecosystems: info.ecosystems)
      end
    end
  end
end
