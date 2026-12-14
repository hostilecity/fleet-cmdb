# The fleet views' distribution filter and labels (UB-DASH #392, ADR 0036 decision 3: one fleet, with the distribution
# shown and filterable; approved mockups docs/mockups/ubuntu/fleet.html, compliance.html, risk.html). Every value reads
# the summary's distribution copy (host_compliance_summaries.distribution, kept by host_compliance_summaries_sync v04),
# through its index with the name tie-break (ADR 0026), never host_inventories per view.
#
# The filter's values, in the URL: each fleet profile release ("debian-13", "ubuntu-26.04": its os id and version_id
# from Ecosystems::TABLE, so a Pro host counts under its release), "not_in_profile" (an inventory naming a release
# outside the profile) and "not_reported" (no inventory, or one with no os id).
module FleetDistributions
  NOT_IN_PROFILE = "not_in_profile".freeze
  NOT_REPORTED = "not_reported".freeze
  NOT_IN_PROFILE_NAME = "Not in the fleet profile".freeze
  NOT_REPORTED_NAME = "Not reported".freeze
  # A summary row migration 20261212392001 left for the backfill (SummaryDistributionBackfill) until it is copied: in no
  # filter value, and named so, never "Not reported" (review of #437).
  UNSYNCED = SummaryDistributionBackfill::UNSYNCED
  UNSYNCED_NAME = "Not known yet".freeze
  # How much of an agent-reported os-release ID and VERSION_ID a release outside the profile shows (review of #437).
  ID_LENGTH = 32
  VERSION_LENGTH = 16

  module_function

  # The URL value of a summary's distribution ("Debian:13", "other" or nil), or nil for a row not copied yet.
  def slug_for(distribution)
    return nil if distribution == UNSYNCED
    return NOT_REPORTED if distribution.nil?
    return NOT_IN_PROFILE if distribution == Ecosystems::DISTRIBUTION_OTHER

    Ecosystems::TABLE.key(distribution).join("-")
  end

  # { url value => the summary's distribution } for every value the filter offers, in its order.
  def values
    Ecosystems.supported.to_h { |profile| [ slug_for(profile), profile ] }
              .merge(NOT_IN_PROFILE => Ecosystems::DISTRIBUTION_OTHER, NOT_REPORTED => nil)
  end

  # The value from a request's parameter, or nil when it is none of them.
  def parse(param) = values.key?(param) ? param : nil

  # The select's options: { "Debian 13" => "debian-13", ..., "Not reported" => "not_reported" }.
  def options = values.to_h { |slug, distribution| [ name_for(distribution), slug ] }

  # The filter's name for a value ("Debian 13", "Not in the fleet profile"), as the empty list and the applied line say it.
  def name(slug) = name_for(values.fetch(slug))

  def name_for(distribution)
    return NOT_REPORTED_NAME if distribution.nil?
    return UNSYNCED_NAME if distribution == UNSYNCED
    return NOT_IN_PROFILE_NAME if distribution == Ecosystems::DISTRIBUTION_OTHER

    Ecosystems.distribution_name(distribution)
  end

  # The condition on the summaries (named summaries) for a value: an equality or IS NULL on the indexed column.
  def condition(slug)
    distribution = values.fetch(slug)
    distribution.nil? ? "summaries.distribution IS NULL" : "summaries.distribution = #{ApplicationRecord.connection.quote(distribution)}"
  end

  # The fleet profile in words, "Debian 13 and Ubuntu 26.04 LTS on x86_64" (ADR 0036; approved mockup ubuntu/states.html).
  def profile_words = "#{Ecosystems.supported.map { |profile| Ecosystems.distribution_name(profile) }.to_sentence(last_word_connector: ' and ')} on x86_64"

  # A release outside the profile as the host reports it ("Ubuntu 26.10", from the summary's os id and version_id), the
  # words of the approved mockups' "Ubuntu 26.10: not in the fleet profile": the ID's first ID_LENGTH characters
  # capitalised, then VERSION_ID's first VERSION_LENGTH. The SQL function host_distribution_name says the same for the
  # sort key, and a spec checks that they agree.
  def release_name(os_id, version_id) = [ os_id.to_s[0, ID_LENGTH].capitalize.presence || "Unknown", version_id&.[](0, VERSION_LENGTH) ].compact.join(" ")
end
