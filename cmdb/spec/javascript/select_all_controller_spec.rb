require "rails_helper"
require "open3"

# The select-all Stimulus controller (#343): the bulk retire's "every host on this page" box.
RSpec.describe "select-all controller" do
  HARNESS_SELECT_ALL = <<~JS.freeze
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: SelectAll } = await import("data:text/javascript," + encodeURIComponent(source))
    const label = { hidden: true }
    const all = { checked: false, indeterminate: false }
    const items = [{ checked: true }, { checked: false }, { checked: false }]
    const c = new SelectAll()
    c.allTarget = all
    c.itemTargets = items
    c.revealTargets = [label]
    const snap = () => ({ hidden: label.hidden, checked: all.checked, indeterminate: all.indeterminate, items: items.map((i) => i.checked) })
    const steps = []
    c.connect(); steps.push(snap())
    all.checked = true; c.toggle(); steps.push(snap())
    items[0].checked = false; c.sync(); steps.push(snap())
    all.checked = false; c.toggle(); steps.push(snap())
    console.log(JSON.stringify(steps))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  it "shows the page box, then ticks, clears, and reports a mixed selection" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", HARNESS_SELECT_ALL, Rails.root.join("app/javascript/controllers/select_all_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    expect(JSON.parse(out)).to eq([
      { "hidden" => false, "checked" => false, "indeterminate" => true, "items" => [ true, false, false ] },
      { "hidden" => false, "checked" => true, "indeterminate" => false, "items" => [ true, true, true ] },
      { "hidden" => false, "checked" => false, "indeterminate" => true, "items" => [ false, true, true ] },
      { "hidden" => false, "checked" => false, "indeterminate" => false, "items" => [ false, false, false ] }
    ])
  end
end
