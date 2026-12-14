require "rails_helper"
require Rails.root.join("db/migrate/20261214385001_add_ubuntu_to_triage_entries")

# UB-TRIAGE-SOURCE (#385): Ubuntu's columns and per-tracker checks, with no Debian row rewritten, and the queued tracker
# changes backfilled as Debian's. The index migration (20261214385002) is concurrent, outside a transaction; its result is
# the schema every spec runs on (spec/services/ubuntu_triage/import_spec.rb).
RSpec.describe AddUbuntuToTriageEntries do
  let(:c) { ApplicationRecord.connection }

  def run(direction)
    ActiveRecord::Migration.suppress_messages { described_class.new.migrate(direction) }
    TriageEntry.reset_column_information
  end

  def ctid(id) = c.select_value("SELECT ctid::text FROM triage_entries WHERE id = #{Integer(id)}")

  def refused(attributes) = expect { TriageEntry.transaction(requires_new: true) { TriageEntry.create!(attributes) } }.to raise_error(ActiveRecord::StatementInvalid, /check constraint/)

  let(:entry) { { tracker: "debian", release: "trixie", package: "tar", cve_id: "CVE-2026-5704", status: "open" } }

  it "keeps every Debian row where it was, backfills queued tracker changes as Debian's, and checks each tracker's values" do
    run(:down)
    debian = TriageEntry.create!(entry.merge(urgency: "low"))
    c.execute("INSERT INTO triage_signal_changes (id, kind, cve_id, created_at) VALUES (#{TriageSignalChange::NEXT_ID}, 'tracker', 'CVE-2026-5704', now())")
    before = ctid(debian.id)
    run(:up)
    expect(ctid(debian.id)).to eq(before) # no rewrite: the row is where it was
    expect(c.select_rows("SELECT kind, tracker FROM triage_signal_changes")).to eq([ %w[tracker debian] ])
    expect(c.select_values("SELECT conname FROM pg_constraint WHERE conrelid = 'triage_entries'::regclass AND NOT convalidated")).to be_empty

    refused(entry.merge(status: "needed")) # Debian keeps its statuses
    refused(entry.merge(priority: "low")) # and has no priority
    refused(entry.merge(urgency: "critical"))
    ubuntu = entry.merge(tracker: "ubuntu", release: "resolute")
    refused(ubuntu.merge(status: "open")) # Ubuntu has its own statuses
    refused(ubuntu.merge(status: "needed", urgency: "low")) # and no urgency
    refused(ubuntu.merge(status: "needed", priority: "unimportant"))
    expect(TriageEntry.create!(ubuntu.merge(status: "needs_triage", priority: "negligible", reason: "x"))).to be_persisted
    expect { TriageEntry.transaction(requires_new: true) { c.execute("UPDATE triage_signal_changes SET tracker = NULL") } }
      .to raise_error(ActiveRecord::StatementInvalid, /triage_signal_changes_tracker_valid/)
    expect { TriageEntry.transaction(requires_new: true) { c.execute("UPDATE triage_signal_changes SET tracker = 'redhat'") } }
      .to raise_error(ActiveRecord::StatementInvalid, /triage_signal_changes_tracker_valid/)

    run(:down) # Ubuntu's rows go with Ubuntu's values; Debian's stay
    expect(c.select_rows("SELECT tracker, status FROM triage_entries")).to eq([ %w[debian open] ])
  ensure
    TriageEntry.reset_column_information
  end
end
