import { Controller } from "@hotwired/stimulus"

// "Select every host on this page" for the bulk retire of likely terminated hosts (#343). The box's label is hidden in the HTML
// and shown only once this controller connects, so a browser without JavaScript never shows a box that does nothing;
// each row's own box works either way. Ticking or clearing a row's box updates the page box (ticked, cleared, or mixed).
//
// A live refresh morphs the page to the server's copy (P1-D05). Unless keep-edits protected the form (a box ticked, or
// focus inside it), that puts the label's hidden attribute back, and Stimulus does not connect a morphed element again,
// so the label is shown again after every morph, as keep-edits listens for it, and the page box follows the rows the
// morph left (review of #345, S5).
export default class extends Controller {
  static targets = ["all", "item", "reveal"]

  connect() {
    this.onMorph = () => this.reveal()
    document.addEventListener("turbo:morph", this.onMorph)
    this.reveal()
  }

  disconnect() {
    document.removeEventListener("turbo:morph", this.onMorph)
  }

  reveal() {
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
