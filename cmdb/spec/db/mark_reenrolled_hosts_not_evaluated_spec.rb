require "rails_helper"
require Rails.root.join("db/migrate/20261221430002_mark_reenrolled_hosts_not_evaluated")

# The upgrade of #430: hosts whose re-enrollment is under way are marked not evaluated in the background; no other is touched.
RSpec.describe MarkReenrolledHostsNotEvaluated do
  include ActiveJob::TestHelper

  def migrate(way = :up) = ActiveRecord::Migration.suppress_messages { described_class.new.migrate(way) }

  it "queues the hosts pending a re-enrollment, or re-enrolled and not reported, and nothing without one" do
    pending, redeemed, reported, plain = Array.new(4) { debian_host.tap { |h| record_config(h) } }
    VulnerabilityMatcher.match!([ pending, redeemed, reported, plain ].map(&:id))
    allow(HostEvidence).to receive(:begin!) # as before the upgrade
    tokens = [ pending, redeemed, reported ].map { |h| Enrollment::IssueToken.call(host: h, actor: Audit::SYSTEM) }
    tokens.last(2).each { |token| Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1) }
    record_inventory(reported)
    report_packages(reported, [ [ "openssl", "3.5.0-1", "openssl" ] ])
    record_config(reported)
    clear_enqueued_jobs

    migrate
    ids = [ pending.id, redeemed.id ].sort
    expect(enqueued_jobs.map { |job| [ job["job_class"], job["arguments"].first["host_ids"] ] }).to eq([ [ "VulnerabilityMatchJob", ids ], [ "CisEvaluationJob", ids ] ])
    perform_enqueued_jobs
    expect(HostVulnerabilityEvaluation.where(reason: "reenrolled").order(:host_id).pluck(:host_id, :reason)).to eq(ids.map { |id| [ id, "reenrolled" ] })

    clear_enqueued_jobs
    expect { migrate(:down) }.not_to have_enqueued_job
  end
end
