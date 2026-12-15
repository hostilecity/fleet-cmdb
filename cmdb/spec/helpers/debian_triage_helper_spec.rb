require "rails_helper"

# Ubuntu's triage in words (UB-TRIAGE-SOURCE): the import summary on Data sources and the file dates it compares.
RSpec.describe DebianTriageHelper, type: :helper do
  def import(state: "succeeded", counts: {}, reason: nil, origin: "feed")
    TriageImport.new(tracker: "ubuntu", state:, counts:, reason:, origin:, last_modified: "Tue, 08 Dec 2026 06:58:36 GMT")
  end

  it "summarises a Ubuntu import per pocket, and says why nothing was imported" do
    held = { "releases" => { "resolute" => { "stored" => 20, "in_file" => 5, "dropped" => 15, "outcome" => "held_back" },
                             "esm-apps/resolute" => { "stored" => 3, "in_file" => 3, "dropped" => 1, "outcome" => "replaced" },
                             "esm-infra/resolute" => { "stored" => 0, "in_file" => 0, "dropped" => 0, "outcome" => "replaced" } },
             "documents" => 1, "malformed" => 2 }
    expect(helper.triage_ubuntu_import_summary(import(state: "held_back", counts: held)))
      .to eq("esm-apps/resolute: 3 kept, 1 removed; resolute: held back (15 of 20 would be removed); 1 document read; 2 malformed")
    expect(helper.triage_ubuntu_import_summary(import(state: "failed", reason: "x answered HTTP 500"))).to eq("Nothing imported: x answered HTTP 500")
    expect(helper.triage_ubuntu_import_summary(import(counts: { "not_modified" => true }))).to eq("Not modified since the last download; nothing imported")
    expect(helper.triage_ubuntu_import_summary(import(counts: { "no_hosts" => true }, origin: "file")))
      .to eq("Nothing imported: no active host uses a Ubuntu release in the release table")
  end

  it "reads a file's date, and none from a date it cannot read" do
    expect(helper.ubuntu_triage_file_date(import)).to eq(Time.utc(2026, 12, 8, 6, 58, 36))
    expect(helper.ubuntu_triage_file_date(TriageImport.new(last_modified: "yesterday"))).to be_nil
    expect(helper.ubuntu_triage_file_date(nil)).to be_nil
    expect(helper.ubuntu_advisory_file_date(nil)).to be_nil
    expect(helper.triage_ubuntu_status_name("pending")).to eq("being worked on")
  end
end
