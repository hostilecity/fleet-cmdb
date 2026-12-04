require "rails_helper"
require Rails.root.join("db/migrate/20261203337001_drop_nothing_evaluated_from_compliance_summaries")

# host_compliance_summaries.nothing_evaluated is dropped (#337): nothing has read it since the old worst-first index went
# (#335). The drop changes only the catalogue, and the lock it needs is taken with a lock_timeout and retries, so it
# never queues the fleet's summary flushes behind it for long. Each example runs in the test's transaction (the
# migration's own transaction becomes a savepoint), so whatever it adds or drops is rolled back.
RSpec.describe DropNothingEvaluatedFromComplianceSummaries do
  # The column's expression as db/schema.rb held it before #337, as PostgreSQL prints it back.
  SCHEMA_EXPRESSION = "((((cis_passed + cis_failed) + cis_not_readable) = 0) AND (NOT (vuln_evaluated OR " \
                      "(((((vuln_critical + vuln_high) + vuln_medium) + vuln_low) + vuln_unknown) > 0))))".freeze

  let(:connection) { ActiveRecord::Base.connection }
  let(:migration) { described_class.new }

  after { HostComplianceSummary.reset_column_information }

  def quiet(&) = ActiveRecord::Migration.suppress_messages(&)
  def column? = connection.select_value("SELECT 1 FROM pg_attribute WHERE attrelid = 'host_compliance_summaries'::regclass AND attname = 'nothing_evaluated' AND NOT attisdropped").present?
  def expression = connection.select_value("SELECT pg_get_expr(d.adbin, d.adrelid) FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum " \
                                           "WHERE a.attrelid = 'host_compliance_summaries'::regclass AND a.attname = 'nothing_evaluated'")
  def relfilenode = connection.select_value("SELECT pg_relation_filenode('host_compliance_summaries')")

  # Another session holding a lock on the summaries that ACCESS EXCLUSIVE waits for, as a long transaction that wrote
  # them would.
  def with_summaries_locked_elsewhere
    other = PG.connect(connection.raw_connection.conninfo_hash.compact.reject { |_, value| value == "" })
    other.exec("BEGIN")
    other.exec("LOCK TABLE host_compliance_summaries IN ROW SHARE MODE")
    yield other.backend_pid
  ensure
    other&.close
  end

  # The test database is loaded from db/schema.rb, which no longer has the column, so each example adds it back with
  # down first.
  it "adds the column back with down, with the values it had, and drops it without rewriting the table" do
    pending_host = create(:host)
    evaluated, = enrolled_host
    vulns_evaluated!(evaluated)
    expect(column?).to be(false)

    quiet { migration.down }
    expect(column?).to be(true)
    expect(expression).to eq(SCHEMA_EXPRESSION)
    values = HostComplianceSummary.where(host_id: [ pending_host.id, evaluated.id ]).order(:host_id).pluck(:host_id, Arel.sql("nothing_evaluated")).to_h
    expect(values).to eq(pending_host.id => true, evaluated.id => false)
    quiet { migration.down } # IF NOT EXISTS: running it again changes nothing

    before = relfilenode
    quiet { migration.up }
    expect(column?).to be(false)
    expect(relfilenode).to eq(before) # catalogue only: no rewrite
    HostComplianceSummary.reset_column_information
    expect(HostComplianceSummary.column_names).not_to include("nothing_evaluated")
    expect(HostComplianceSummary.drift).to be_empty
    quiet { migration.up } # IF EXISTS
  end

  it "gives up waiting for the lock after lock_timeout, tries again after a pause, and raises after the last try, changing nothing" do
    stub_const("#{described_class}::LOCK_TIMEOUT", "50ms")
    stub_const("#{described_class}::TRIES", 2)
    allow(migration).to receive(:sleep)
    lines = []
    allow(migration).to receive(:say) { |message, *| lines << message }
    outer = connection.select_value("SELECT current_setting('lock_timeout')")

    with_summaries_locked_elsewhere do |holder|
      expect { migration.down }.to raise_error(ActiveRecord::LockWaitTimeout, /lock not granted in 2 tries of 50ms; nothing changed/) { |error|
        expect(error.message).to include("find it with #{described_class::HOLDERS}", "run a one-off migration container again")
      }
      expect { migration.up }.to raise_error(ActiveRecord::LockWaitTimeout)
      # The query the message names finds the session holding the lock, with the migration no longer waiting.
      expect(connection.select_values(described_class::HOLDERS.delete_suffix(";")).map(&:to_i)).to include(holder)
    end
    expect(migration).to have_received(:sleep).with(described_class::PAUSE).twice
    expect(lines.first).to eq("host_compliance_summaries: lock not granted in 50ms (try 1 of 2); trying again in 5 s")
    expect(column?).to be(false)
    expect(connection.select_value("SELECT current_setting('lock_timeout')")).to eq(outer) # not left set for the rest of the transaction
  end

  it "goes on once a lock held elsewhere is released between tries" do
    stub_const("#{described_class}::LOCK_TIMEOUT", "50ms")
    other = PG.connect(connection.raw_connection.conninfo_hash.compact.reject { |_, value| value == "" })
    other.exec("BEGIN")
    other.exec("LOCK TABLE host_compliance_summaries IN ROW SHARE MODE")
    allow(migration).to receive(:sleep) { other.exec("COMMIT") }

    quiet { migration.down }
    expect(migration).to have_received(:sleep).once
    expect(column?).to be(true)
  ensure
    other&.close
  end

  it "runs outside the migration's transaction, so it never sleeps between tries holding one open" do
    expect(described_class.disable_ddl_transaction).to be(true)
  end

  it "retries only a lock not granted: any other error is raised at once, as it is" do
    allow(migration).to receive(:sleep)
    allow(ScopedLockTimeout).to receive(:within).and_raise(ActiveRecord::QueryCanceled, "canceling statement due to statement timeout")

    expect { quiet { migration.up } }.to raise_error(ActiveRecord::QueryCanceled, "canceling statement due to statement timeout")
    expect(ScopedLockTimeout).to have_received(:within).once
    expect(migration).not_to have_received(:sleep)
  end
end
