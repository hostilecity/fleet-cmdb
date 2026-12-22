# A distribution tracker's triage of one CVE for one source package in one release (P2-S16, ADR 0022), as the
# last import that stored the release left it. An annotation beside a finding: nothing reads it to decide a
# finding's state, severity, or counts.
#
# Debian's rows (tracker "debian"):
# - status: "open", "resolved", or "undetermined", as the tracker says.
# - urgency: "unimportant", "low", "medium", "high", or "end-of-life", or nil when none is assigned
#   ("not yet assigned", empty); urgency_raw keeps the tracker's text ("low*").
# - no_dsa: the security team plans no advisory for it; no_dsa_note is their note ("Minor issue") and
#   no_dsa_reason nil for a plain no-DSA, or "postponed" or "ignored".
# - next_point_update: a fix is planned for the release's next point release.
#
# Ubuntu's rows (tracker "ubuntu", UB-TRIAGE-SOURCE; UbuntuTriage::Document says how VEX maps to them):
# - release is the pocket: "resolute", or "esm-apps/resolute" for a row of Ubuntu Pro's ESM pockets (pro_pocket).
# - status: one of UBUNTU_STATUSES; fixed_version for released.
# - priority: Ubuntu's, "critical" to "negligible", or nil when VEX gives none; urgency_raw keeps the word as written.
#   urgency stays nil, so no Debian rule ever reads a Ubuntu priority.
# - reason: VEX's free text after "CVE Notes / justification:", cleaned and capped.
# The database's checks hold each tracker to its own values.
class TriageEntry < ApplicationRecord
  STATUSES = %w[open resolved undetermined].freeze
  URGENCIES = %w[unimportant low medium high end-of-life].freeze
  UBUNTU_STATUSES = %w[needed needs_triage deferred ignored pending released not_affected dne].freeze
  UBUNTU_PRIORITIES = %w[critical high medium low negligible].freeze

  # The ESM service whose pocket a Ubuntu row is from ("esm-apps"), or nil: a fix there needs Ubuntu Pro.
  def pro_pocket = tracker == UbuntuTriage::TRACKER ? UbuntuTriage.pro_pocket(release) : nil
end
