require "rails_helper"

# No view, helper or control template names Debian 13 where it means any supported distribution (UB-NEUTRAL, UB-S36;
# FR-S.7, owner decision 3 of ADR 0036). A guard against new text, not a parser: every "Debian 13", "debian-13" and
# "Debian:13" in these files, comments included, must be in the allow-list below, with the number of times it appears
# and why the place is Debian's own. An entry for a place another issue still changes (UB-S35) names that issue, which
# removes the entry. Operations documents are not guarded: they rightly quote Debian measurements.
RSpec.describe "Distribution-neutral wording" do
  pattern = /Debian 13|debian-13|Debian:13/
  roots = %w[app/views app/helpers]
  files = roots.flat_map { |root| Dir[Rails.root.join(root, "**", "*").to_s].select { |path| File.file?(path) } } +
          [ Rails.root.join("config/triage_controls.yml").to_s ]

  # path (from cmdb/) => [times it names Debian 13, why]
  allowed = {
    "app/views/agent_installs/show.html.erb" => [ 1, "names both distributions the agent supports (\"Needs Debian 13 or Ubuntu 26.04 LTS\", UB-AGENT-INSTALL)" ],
    "app/helpers/agent_releases_helper.rb" => [ 1, "a comment naming both distributions whose archives carry the install commands' packages" ],
    "app/helpers/debian_triage_helper.rb" => [ 1, "Debian's tracker lines: a comment on the Debian release name the tracker panel shows" ]
  }

  found = files.to_h { |path| [ Pathname(path).relative_path_from(Rails.root).to_s, File.read(path, encoding: "UTF-8").scan(pattern).size ] }.reject { |_, n| n.zero? }

  it "reads the views, the helpers and the control template" do
    relative = files.map { |path| Pathname(path).relative_path_from(Rails.root).to_s }
    expect(relative).to include("app/views/rules/index.html.erb", "app/views/pages/privacy.html.erb", "app/helpers/rules_helper.rb", "config/triage_controls.yml")
  end

  it "finds Debian 13 only in the allow-listed places, as often as each is allowed" do
    unexpected = found.reject { |path, n| allowed.dig(path, 0) == n }
    expect(unexpected).to be_empty,
                          "these files name Debian 13 where the allow-list does not expect it: #{unexpected}. Name every supported distribution, or " \
                          "the host's own (UB-NEUTRAL); a Debian-only place goes in the allow-list with its reason"
  end

  it "has no allow-list entry for a place that no longer names Debian 13" do
    expect(allowed.keys - found.keys).to be_empty
  end

  it "fails on new text that names Debian 13" do
    %w[Debian\ 13 debian-13 Debian:13].each { |words| expect("Needs #{words} hosts".scan(pattern).size).to eq(1) }
  end
end
