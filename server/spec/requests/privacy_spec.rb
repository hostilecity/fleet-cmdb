require "rails_helper"

# The privacy page: public on the dashboard hostname (Google's OAuth consent screen links to it), linked from the
# sign-in page, and not served on the agent hostname.
RSpec.describe "Privacy page", type: :request do
  it "is readable without signing in, and the sign-in page links to it" do
    get privacy_path
    expect(response).to have_http_status(:ok)
    expect(page.at_css("h1").text).to eq("Privacy")
    expect(page.at_css("title").text).to eq("Privacy · Fleet Security")
    expect(page.at_css("article.privacy").text).to include("Your password stays with Google", "kept permanently", "never passwords")
    expect(page.at_css("article.privacy a[href='/']").text).to eq("Back to Fleet Security")

    get sign_in_path
    expect(page.at_css(".sign-in a[href='/privacy']").text).to eq("Privacy")
  end

  it "is the same page when signed in" do
    allow_operator("operator@example.com")
    sign_in_with_google
    get privacy_path
    expect(response).to have_http_status(:ok)
    expect(page.at_css("h1").text).to eq("Privacy")
  end

  # #433 (ADR 0035): the page names every service the server is set up to send something to.
  it "names Sentry and what an error report holds when SENTRY_DSN is set, and not otherwise" do
    get privacy_path
    expect(page.at_css("article.privacy").text).not_to include("Sentry")

    stub_const("ENV", ENV.to_h.merge("SENTRY_DSN" => "https://key@sentry.example.test/1"))
    get privacy_path
    expect(page.at_css("#error_reports").text).to eq(
      "Sentry receives a report when something goes wrong on the server: the kind of error, where in the code it happened, the address of the page " \
      "and of the page you came from, and your browser's type, language and operating system. It does not receive your network address, your cookies, your sign-in details, or anything you typed (Sentry's privacy policy)."
    )
    expect(page.at_css("#error_reports a")["href"]).to eq("https://sentry.io/privacy/")
    expect(page.at_css("article.privacy > p.muted").text).to eq("Last updated 21 December 2026")
  end

  it "is not served on the agent hostname" do
    host! Rails.configuration.x.fleet_hosts.agent
    get "/privacy"
    expect(response).to have_http_status(:not_found)
  end
end
