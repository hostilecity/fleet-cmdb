import { Controller } from "@hotwired/stimulus"

// "Select every host on this page" for the bulk retire of likely terminated hosts (#343). The box's label is hidden in the HTML
// and shown only once this controller connects, so a browser without JavaScript never shows a box that does nothing;
// each row's own box works either way. Ticking or clearing a row's box updates the page box (ticked, cleared, or mixed).
export default class extends Controller {
  static targets = ["all", "item", "reveal"]

  connect() {
    this.revealTargets.forEach((element) => { element.hidden = false })
    this.sync()
  }

  toggle() {
    this.itemTargets.forEach((item) => { item.checked = this.allTarget.checked })
    this.allTarget.indeterminate = false
  }

  sync() {
    const ticked = this.itemTargets.filter((item) => item.checked).length
    this.allTarget.checked = ticked > 0 && ticked === this.itemTargets.length
    this.allTarget.indeterminate = ticked > 0 && ticked < this.itemTargets.length
  }
}
