require "rails_helper"
require Rails.root.join("db/migrate/20261224503001_add_reboot_unknown_reason_to_host_applicability")

# Hosts whose agent already could not tell whether a reboot is required get the reason at the upgrade (#503). The index is
# built CONCURRENTLY, which cannot run in the test's transaction, so those statements are recorded; db/schema.rb holds it.
RSpec.describe AddRebootUnknownReasonToHostApplicability do
  let(:connection) { ActiveRecord::Base.connection }
  let(:migration) { described_class.new }
  let(:sent) { [] }
  let(:create) { "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{described_class::INDEX} ON host_applicability (host_id) WHERE reboot_unknown_reason IS NOT NULL" }

  before { allow(migration).to receive(:execute).and_wrap_original { |run, sql| sql.include?("CONCURRENTLY") ? sent << sql : run.call(sql) } }

  def run(direction) = ActiveRecord::Migration.suppress_messages { migration.public_send(direction) }
  def reason(host) = HostApplicability.where(host_id: host.id).pick(:reboot_unknown_reason)
  def warning(message, field: "reboot_required") = { "field" => field, "message" => message }

  it "fills in the reason from the last inventory's warnings, and only where a reboot is not known to be required" do
    unknown, required, other, = hosts = Array.new(4) { enrolled_host.first }
    hosts.each { |host| record_inventory(host) }
    { unknown => [ warning("permission denied"), warning("timed out", field: "kernel_build"), warning("damaged") ], required => [ warning("no list") ],
      other => [ warning("timed out", field: "kernel_build") ] }.each { |host, warnings| host.inventory.update_columns(warnings:) }
    HostApplicability.delete_all
    HostApplicability.create!(host: required, reboot_required: true)
    2.times do # it can be run again
      run(:up)
      expect(hosts.map { |host| reason(host) }).to eq([ "permission denied; damaged", nil, nil, nil ])
    end
    expect(sent).to eq([ create ] * 2)
  end

  it "builds again an index that a stopped build left INVALID, and drops the column on the way down" do
    connection.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = '#{described_class::INDEX}'::regclass")
    run(:up)
    expect(sent).to eq([ "DROP INDEX CONCURRENTLY IF EXISTS #{described_class::INDEX}", create ])
    run(:down)
    expect(connection.column_exists?(:host_applicability, :reboot_unknown_reason)).to be(false)
  end
end
