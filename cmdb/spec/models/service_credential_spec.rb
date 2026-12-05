require "rails_helper"

# Service credentials for the operator API (OP-CREDS #346, OP-S01, ADR 0033).
RSpec.describe ServiceCredential do
  def issue(**options) = described_class.issue!(name: "VM console", scopes: %w[hosts:read], expiry: "90d", created_by: nil, **options)

  describe ".issue!" do
    it "stores only a digest of a 256-bit secret, with a svc_ key id, and returns the plaintext once" do
      issued = issue(scopes: %w[hosts:retire hosts:read hosts:read])
      credential = issued.record.reload
      key_id, secret = issued.plaintext.split(".", 2)
      expect(key_id).to eq(credential.key_id)
      expect(key_id).to match(/\Asvc_[A-Za-z0-9]{20}\z/)
      expect(secret.length).to eq(43) # 32 random bytes, base64url
      expect(credential.secret_digest).to eq(AgentApi.digest(secret))
      expect(credential.attributes.values.map(&:to_s).join).not_to include(secret)
      expect(credential.scopes).to eq(%w[hosts:read hosts:retire]) # in the fixed order, once each
      expect(issued.inspect).to eq("#<ServiceCredential::Issued key_id=#{key_id} [FILTERED]>")
      expect(issued.to_s).not_to include(secret)
    end

    it "takes only the fixed expiries: 90 days, 1 year, or never" do
      now = Time.zone.parse("2026-12-04 12:00:00 UTC")
      expect(issue(expiry: "90d", now:).record.expires_at).to eq(now + 90.days)
      expect(issue(expiry: "1y", now:).record.expires_at).to eq(now + 1.year)
      expect(issue(expiry: "never", now:).record.expires_at).to be_nil
      expect { issue(expiry: "30d") }.to raise_error(ArgumentError, /90d, 1y, never/)
    end

    it "refuses unknown or no scopes, a blank or control-character name, and a key id without the prefix" do
      expect { issue(scopes: %w[tasks:create]) }.to raise_error(ActiveRecord::RecordInvalid, /unknown scope: tasks:create/)
      expect { issue(scopes: []) }.to raise_error(ActiveRecord::RecordInvalid, /at least one scope/)
      expect { issue(name: " ") }.to raise_error(ActiveRecord::RecordInvalid, /Name can't be blank/)
      expect { issue(name: "a\u0007b") }.to raise_error(ActiveRecord::RecordInvalid, /printable/)
      record = issue.record
      savepoint = ->(&change) { described_class.transaction(requires_new: true, &change) }
      expect { savepoint.() { record.update_column(:key_id, "fa_#{'a' * 20}") } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_key_id_prefix/)
      expect { savepoint.() { record.update_column(:scopes, %w[tasks:create]) } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_scopes_valid/)
    end
  end

  describe ".authenticate" do
    it "accepts the exact credential until it expires or is revoked, and nothing else" do
      issued = issue
      header = "Bearer #{issued.plaintext}"
      expect(described_class.authenticate(header)).to eq(issued.record)
      key_id, secret = issued.plaintext.split(".", 2)
      expect(described_class.authenticate("Bearer #{key_id}.#{secret.reverse}")).to be_nil
      expect(described_class.authenticate("Bearer svc_#{'A' * 20}.#{secret}")).to be_nil # unknown key id
      expect(described_class.authenticate(issued.plaintext)).to be_nil # no scheme
      expect(described_class.authenticate(nil)).to be_nil
      expect(described_class.authenticate(header, now: issued.record.expires_at)).to be_nil
      issued.record.revoke!
      expect(described_class.authenticate(header)).to be_nil
    end

    it "compares in constant time, against a dummy digest when the key id is unknown" do
      issued = issue
      expect(ActiveSupport::SecurityUtils).to receive(:secure_compare).with(anything, described_class::UNKNOWN_KEY_DIGEST).and_call_original
      described_class.authenticate("Bearer svc_#{'B' * 20}.#{issued.plaintext.split('.', 2).last}")
    end

    it "accepts a credential that never expires until it is revoked" do
      issued = issue(expiry: "never")
      expect(described_class.authenticate("Bearer #{issued.plaintext}", now: 50.years.from_now)).to eq(issued.record)
      issued.record.revoke!
      expect(described_class.authenticate("Bearer #{issued.plaintext}")).to be_nil
    end
  end

  describe "states and expiry" do
    it "is active, expired, or revoked, and warns 14 days ahead with whole days left" do
      now = Time.current
      credential = issue(now:).record
      expect([ credential.state(now), credential.expiring_soon?(now), credential.days_left(now) ]).to eq([ "active", false, 90 ])
      expect(credential.expiring_soon?(credential.expires_at - 14.days)).to be(true)
      expect(credential.days_left(credential.expires_at - 2.hours)).to eq(1)
      expect(credential.state(credential.expires_at)).to eq("expired")
      expect(credential.expiring_soon?(credential.expires_at)).to be(false)
      never = issue(expiry: "never").record
      expect([ never.never_expires?, never.expiring_soon?, never.days_left ]).to eq([ true, false, nil ])
      never.revoke!
      expect(never.state).to eq("revoked")
      expect(described_class.active.to_a).to eq([ credential ])
      expect(described_class.expiring_soon(credential.expires_at - 1.day).to_a).to eq([ credential ])
      expect(described_class.expiring_soon(now).to_a).to eq([])
      expect(described_class.expiring_soon(credential.expires_at + 1.day).to_a).to eq([ credential ]) # expired and not revoked: still named
      expect([ credential.replaceable?, never.replaceable? ]).to eq([ true, false ])
    end

    it "revokes once and keeps the first time" do
      credential = issue.record
      credential.revoke!(1.hour.ago)
      first = credential.revoked_at
      credential.revoke!
      expect(credential.reload.revoked_at).to be_within(1.second).of(first)
    end

    it "names the scope that is high risk, and who made it" do
      operator = create(:operator, email: "maker@example.com")
      credential = issue(scopes: %w[hosts:read hosts:reenroll], created_by: operator).record
      expect([ credential.high_risk?, credential.scope?("hosts:reenroll"), credential.scope?(:hosts_retire) ]).to eq([ true, true, false ])
      expect(credential.created_by_label).to eq("maker@example.com")
      expect(issue.record.created_by_label).to eq("command line")
      expect(credential.audit_actor_type).to eq("service_credential")
    end
  end

  describe "#record_use!" do
    it "writes at most every 5 minutes, and at once from a new address, outside any transaction of its own" do
      credential = issue.record
      now = Time.current.change(usec: 0)
      expect(credential.record_use!("192.0.2.10", now)).to be(true)
      expect(credential.reload.attributes.values_at("last_used_at", "last_used_from")).to eq([ now, "192.0.2.10" ])
      expect(credential.record_use!("192.0.2.10", now + 4.minutes)).to be(false)
      expect(credential.reload.last_used_at).to eq(now)
      expect(credential.record_use!("198.51.100.7", now + 4.minutes)).to be(true) # a new address shows at once
      expect(credential.reload.attributes.values_at("last_used_at", "last_used_from")).to eq([ now + 4.minutes, "198.51.100.7" ])
      expect(credential.record_use!("198.51.100.7", now + 9.minutes + 1.second)).to be(true)
      expect(credential.reload.last_used_at).to eq(now + 9.minutes + 1.second)
      expect(AuditEntry.where(target_type: "ServiceCredential").count).to eq(0) # not audited
    end

    it "is one statement, so two requests cannot lose the newer address" do
      credential = issue.record
      expect(count_queries { credential.record_use!("192.0.2.10") }).to eq(1)
    end
  end

  describe "the cap on never-enrolled pending hosts" do
    it "counts only pending hosts this credential made that never had an agent credential" do
      credential = issue(scopes: %w[hosts:preregister]).record
      other = issue(scopes: %w[hosts:preregister]).record
      create_list(:host, 2, created_by_service_credential: credential)
      create(:host, created_by_service_credential: other)
      create(:host, :active, created_by_service_credential: credential)
      mid = create(:host, created_by_service_credential: credential)
      AgentCredential.issue!(host: mid).record.revoke! # pending mid re-enrollment: not new
      expect(credential.never_enrolled_pending_hosts.count).to eq(2)
      expect(credential.pending_host_cap_reached?(3)).to be(false)
      expect(credential.pending_host_cap_reached?(2)).to be(true)
      expect(credential.pending_host_cap_reached?).to be(false) # the setting, 25 by default
    end
  end

  describe "lineage and managed hosts" do
    it "starts a lineage named after itself, which only a replace passes on, and manages exactly that lineage's hosts" do
      first = issue.record
      expect(first.lineage_id).to eq(first.id)
      mine = create(:host, created_by_service_credential: first)
      expect(mine.created_by_lineage_id).to eq(first.lineage_id) # set with the creator
      second = ServiceCredentials::Replace.call(first, expiry: "90d", actor: Audit::SYSTEM).record
      own = create(:host, created_by_service_credential: second)
      create(:host) # the dashboard's
      expect(second.lineage_id).to eq(first.lineage_id)
      expect(second.managed_hosts).to contain_exactly(mine, own)
      expect(first.reload.managed_hosts).to be_empty
      expect(second.never_enrolled_pending_hosts).to contain_exactly(mine, own)
      expect(issue.record.managed_hosts).to be_empty
    end

    context "with planner statistics for 2,000 hosts" do
      # ANALYZE writes pg_class.reltuples and relpages in place, not transactionally, so the example's rollback leaves
      # them at about 2,000 on an empty table. Analyse it again once the rows are gone, so no later plan spec in this
      # process plans against them (review of #357, N6).
      after(:all) { ActiveRecord::Base.connection.execute("ANALYZE hosts") } # rubocop:disable RSpec/BeforeAfterAll

      it "finds a managed host by id with one index probe, however long the lineage" do
        credential = issue.record
        host = create(:host, created_by_service_credential: credential)
        # A tiny test table may be read whole, and any index with id in it (index_hosts_on_hostname is (hostname, id),
        # #347) scanned whole for the same cost as a probe. With 2,000 other hosts and fresh statistics, only a probe is
        # cheap, and the lineage index must serve it.
        now = Time.current
        Host.insert_all(Array.new(2_000) { |i| { name: "other-#{i}", hostname: "other-#{i}.example.lan", created_at: now, updated_at: now } })
        plan = Host.transaction do
          Host.connection.execute("ANALYZE hosts")
          Host.connection.execute("SET LOCAL enable_seqscan = off")
          Host.connection.select_values("EXPLAIN #{credential.managed_hosts.where(id: host.id).to_sql}").join("\n")
        end
        expect(plan).to include("index_hosts_on_created_by_lineage_id")
        expect(count_queries { credential.managed_hosts.find(host.id) }).to eq(1)
      end
    end
  end

  describe ".lock_for_write" do
    it "locks a usable credential's row FOR SHARE, and finds no revoked, expired, or missing one" do
      credential = issue.record
      sql = []
      callback = ->(*, payload) { sql << payload[:sql] }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") do
        described_class.transaction { expect(described_class.lock_for_write(credential.id)).to eq(credential) }
      end
      expect(sql.grep(/FOR SHARE/).size).to eq(1)
      expect(described_class.lock_for_write(credential.id, now: credential.expires_at)).to be_nil
      expect(described_class.lock_for_write(0)).to be_nil
      credential.revoke!
      expect(described_class.lock_for_write(credential.id)).to be_nil
    end
  end

  it "reads a key id from a header without the database" do
    expect(described_class.key_id_from("Bearer svc_#{'a' * 20}.#{'b' * 43}")).to eq("svc_#{'a' * 20}")
    expect(described_class.key_id_from("Bearer fa_x.y")).to be_nil
  end
end
