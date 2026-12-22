require "ipaddr"

# Where an apt source's packages come from, as the agent may name it: "mirror.example.lan:3142",
# "mirror+http:mirror.example.lan", "file:" (UB-AGENT-EVIDENCE; agent/src/facts/apt_uri.rs has the same rules). The agent
# reads it out of a URI that can hold a password, so the server keeps only what cannot be part of one (review of #497).
module AptPlaces
  HOSTED = %w[mirror mirror+http mirror+https mirror+ftp tor tor+http tor+https tor+mirror tor+mirror+http tor+mirror+https].freeze
  UNNAMED = %w[file copy cdrom mirror+file mirror+copy rsh ssh s3 gs ar+http ar+https].freeze
  LABEL = /[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?/ # with the "_" that names on a private network can have
  SERVER = /\A(?:(?<name>#{LABEL}(?:\.#{LABEL})*)|\[(?<address>[0-9a-f:.]{2,45})\])(?::(?<port>\d{1,5}))?\z/
  WORD = %r{\A[A-Za-z0-9._~+/:$()-]+\z}

  # What each fact's entries are made of; true when the entry can be kept.
  FACTS = {
    "apt.sources" => ->(words) { words.size >= 2 && place?(words.first) && words.drop(1).all?(WORD) },
    "apt.vendor_packages" => ->(words) { words.size == 4 && server?(words.last) && words.first(3).all?(WORD) }
  }.freeze

  # Whether a fact that names hosts has only entries that can be kept; true for every other fact.
  def self.valid?(key, value) = !FACTS.key?(key) || value.all? { |entry| FACTS.fetch(key).call(entry.split(/ /, -1)) }

  def self.place?(text)
    method, colon, rest = text.partition(":")
    return true if colon == ":" && rest.empty? && UNNAMED.include?(method)
    return server?(rest) if HOSTED.include?(method) && rest.present?

    server?(text)
  end

  def self.server?(text)
    match = SERVER.match(text) or return false
    return false if match[:port] && match[:port].to_i > 65_535

    match[:name] ? match[:name].length <= 253 : IPAddr.new(match[:address]).ipv6?
  rescue IPAddr::Error
    false
  end
end
