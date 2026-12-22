require "rails_helper"

# No view, helper or control template names Debian 13 where it means any supported distribution (UB-NEUTRAL, UB-S36;
# FR-S.7, owner decision 3 of ADR 0036). A guard against new text, not a parser: every Debian 13 in these files,
# comments included, must be in the allow-list below, with the number of times it appears and why the place is
# Debian's own. An entry for a place another issue still changes (UB-S35) names that issue, which removes the entry.
# Operations documents are not guarded: they rightly quote Debian measurements.
#
# "Debian 13" is matched in the forms pages and benchmarks write it (review of #432): any case ("debian 13", the
# rule language's os id), "Debian Linux 13" and "Debian GNU/Linux 13" (CIS's and PRETTY_NAME's), with a space, a
# non-breaking space or "&nbsp;" between the words, and "debian-13" and "Debian:13" (the starter file, the OSV
# ecosystem). "Debian 130" is not Debian 13.
RSpec.describe "Distribution-neutral wording" do
  space = /(?:\s|&nbsp;| )+/
  pattern = /debian#{space}(?:gnu\/)?(?:linux#{space})?13(?!\d)|debian-13(?!\d)|debian:13(?!\d)/i

  # path (relative to root) => times it names Debian 13, for every guarded file under root that names it.
  scan = lambda do |root|
    root = Pathname(root)
    files = %w[app/views app/helpers].flat_map { |dir| Dir[root.join(dir, "**", "*").to_s].select { |path| File.file?(path) } } +
            [ root.join("config/triage_controls.yml").to_s ].select { |path| File.file?(path) }
    files.to_h { |path| [ Pathname(path).relative_path_from(root).to_s, File.read(path, encoding: "UTF-8").scan(pattern).size ] }.reject { |_, n| n.zero? }
  end
  # The files that name Debian 13 other than as the allow-list expects.
  unexpected = ->(found, allowed) { found.reject { |path, n| allowed.dig(path, 0) == n } }

  # path (from server/) => [times it names Debian 13, why]
  allowed = {
    "app/views/agent_installs/show.html.erb" => [ 1, "names both distributions the agent supports (\"Needs Debian 13 or Ubuntu 26.04 LTS\", UB-AGENT-INSTALL)" ],
    "app/helpers/agent_releases_helper.rb" => [ 1, "a comment naming both distributions whose archives carry the install commands' packages" ],
    "app/helpers/debian_triage_helper.rb" => [ 1, "Debian's tracker lines: a comment on the Debian release name the tracker panel shows" ],
    "app/views/task_creations/confirm.html.erb" => [ 1, "names the fleet profile's two releases (\"Debian 13 or Ubuntu 26.04 LTS, on x86_64\", UB-TASKS)" ],
    "app/views/task_creations/guides/_apply_package_updates.html.erb" => [ 2, "names both releases the update task runs on (UB-TASKS)" ],
    "app/helpers/tasks_helper.rb" => [ 1, "the not_in_fleet_profile refusal names the fleet profile's two releases (UB-TASKS)" ],
    "app/helpers/rules_helper.rb" => [ 3, "comments quoting the rule language's platforms (\"debian 13\", \"2 hosts are not debian 13\", the fleet profile's hint), never page words of their own" ]
  }

  let(:found) { scan.call(Rails.root) }

  it "reads the views, the helpers and the control template" do
    expect(found.keys).to include("app/helpers/rules_helper.rb")
    expect(File).to exist(Rails.root.join("config/triage_controls.yml"))
  end

  it "finds Debian 13 only in the allow-listed places, as often as each is allowed" do
    extra = unexpected.call(found, allowed)
    expect(extra).to be_empty,
                     "these files name Debian 13 where the allow-list does not expect it: #{extra}. Name every supported distribution, or " \
                     "the host's own (UB-NEUTRAL); a Debian-only place goes in the allow-list with its reason"
  end

  it "has no allow-list entry for a place that no longer names Debian 13" do
    expect(allowed.keys - found.keys).to be_empty
  end

  it "flags a view, a helper or the control template that names Debian 13 in any of its forms, and nothing else" do
    Dir.mktmpdir do |root|
      root = Pathname(root)
      %w[app/views/rules app/helpers config].each { |dir| root.join(dir).mkpath }
      root.join("app/views/rules/index.html.erb").write(<<~ERB)
        <%= search_field_tag :q, nil, placeholder: "ssh or CIS Debian Linux 13 5.1" %>
        <p>Runs on Debian GNU/Linux 13 and Debian&nbsp;13 and Debian 13, as cis debian 13 says.</p>
        <p>Not Debian 130, nor debian-130, nor Ubuntu 26.04 LTS.</p>
      ERB
      root.join("app/helpers/new_helper.rb").write(%(# FILE=config/rules/debian-13.yml for Debian:13\n))
      root.join("config/triage_controls.yml").write(%(n3: "Debian 13 no longer supports it"\n))
      root.join("app/helpers/quiet_helper.rb").write(%(# Ubuntu 26.04 LTS only\n))

      found = scan.call(root)
      expect(found).to eq("app/views/rules/index.html.erb" => 5, "app/helpers/new_helper.rb" => 2, "config/triage_controls.yml" => 1)
      expect(unexpected.call(found, allowed).keys).to match_array(found.keys)
      expect(unexpected.call(found, allowed.merge("app/helpers/new_helper.rb" => [ 2, "allowed" ]))).not_to have_key("app/helpers/new_helper.rb")
      expect(unexpected.call(found, allowed.merge("app/helpers/new_helper.rb" => [ 1, "one fewer than found" ]))).to have_key("app/helpers/new_helper.rb")
    end
  end
end
