require "rails_helper"

# Server hardening (NFR-1, P1-S12): Content Security Policy, CSRF protection on every dashboard form and
# state-changing route, session cookie flags, and the production host allowlist. Escaping of hostile input is in
# hostile_input_spec.rb; parameter filtering of real log output is in structured_logging_spec.rb.
RSpec.describe "Security hardening", type: :request do
  def csp = response.headers["Content-Security-Policy"].to_s

  def directive(name) = csp.split(";").map(&:strip).find { |d| d.start_with?("#{name} ") }

  # The pages an operator can open, with whatever they need to exist. Used by the CSP and CSRF checks.
  def dashboard_pages
    host, = enrolled_host
    release_for_rollout
    request_record = start_onboarding(client_ip: "192.0.2.10").record
    rule, = define_cis_rules(cis_rule_hash)
    [ "/", "/hosts/new", "/hosts/#{host.id}", "/hosts/#{host.id}/edit", "/hosts/#{host.id}/revoke", "/hosts/#{host.id}/retire",
      "/hosts/#{host.id}/reenroll", "/settings", "/audit", "/agents", "/agents/install", "/onboard", "/onboard/#{request_record.user_code}",
      "/jobs/failed", "/data-sources", "/rules", "/rules/new", "/rules/import", "/rules/#{rule.id}", "/rules/#{rule.id}/edit", "/rules/#{rule.id}/disable",
      "/settings/second-factor", "/settings/second-factor/setup", "/tasks", "/tasks/new" ]
  end

  # The response has a CSP nonce on every inline script and style, no inline handler or style attribute, and nothing
  # from another origin.
  def url_attributes = %w[src href action formaction data srcset imagesrcset poster ping background xlink:href codebase archive manifest]
  def list_attributes = %w[srcset imagesrcset ping]
  # Another origin: any scheme but data: (which img-src allows), or a protocol-relative start, with the forms browsers
  # accept: any case, leading whitespace, and backslashes counted as slashes.
  def other_origin = %r{\A\s*(?:[a-z][a-z0-9+.\-]*:(?<!data:)|[/\\]{2})}i

  def loaded_urls(doc = page)
    urls = doc.xpath("//@*").select { |attr| url_attributes.include?(attr.name) && !(attr.name == "href" && attr.parent.name == "a") }
               .flat_map { |attr| list_attributes.include?(attr.name) ? attr.value.split(/[\s,]+/) : [ attr.value ] }
    urls += doc.css("meta[http-equiv]").select { |meta| meta["http-equiv"].casecmp?("refresh") }
                .map { |meta| meta["content"].to_s[/url\s*=\s*['"]?(.*)/i, 1].to_s }
    urls + doc.css("style").flat_map { |style| style.text.scan(/url\(\s*['"]?([^'")]+)/).flatten }
  end

  def expect_page_within_csp(label)
    nonce = csp[/script-src [^;]*'nonce-([^']+)'/, 1]
    inline = page.css("script:not([src]), style")
    expect(inline).not_to be_empty
    expect(inline.map { |node| node["nonce"] }.uniq).to eq([ nonce ]), "inline code without the nonce on #{label}"
    expect(page.xpath("//@*[starts-with(name(), 'on')]")).to be_empty, "inline event handler on #{label}"
    expect(page.css("[style]")).to be_empty, "style attribute on #{label}"
    # Every attribute that makes the browser load or send something, on any element (links the operator clicks are
    # not loads), plus meta refresh and url() in style blocks. Values, not every attribute, so the random base64 nonce,
    # which can start with "//", is never read as a URL.
    expect(loaded_urls).to all(satisfy { |url| !url.match?(other_origin) }), "external resource on #{label}"
  end

  describe "Content Security Policy" do
    it "is sent on the sign-in page and on every dashboard page" do
      get "/sign_in"
      expect(csp).to be_present

      sign_in_operator
      dashboard_pages.each do |path|
        get path
        expect(response).to have_http_status(:ok), "GET #{path}"
        expect(csp).to be_present, "no CSP on #{path}"
      end
    end

    it "allows scripts and styles from this site or with the request's nonce, and nothing from other origins" do
      get "/sign_in"

      nonce = csp[/script-src [^;]*'nonce-([^']+)'/, 1]
      expect(nonce).to be_present
      expect(directive("default-src")).to eq("default-src 'none'")
      expect(directive("script-src")).to eq("script-src 'self' 'nonce-#{nonce}'")
      expect(directive("style-src")).to eq("style-src 'self' 'nonce-#{nonce}'")
      expect(csp).not_to match(/unsafe-inline|unsafe-eval|\*|http:|data:.*script/)
      expect(directive("object-src")).to eq("object-src 'none'")
      expect(directive("frame-ancestors")).to eq("frame-ancestors 'none'")
      expect(directive("base-uri")).to eq("base-uri 'self'")
      expect(directive("form-action")).to eq("form-action 'self' https://accounts.google.com")
      expect(directive("connect-src")).to eq("connect-src 'self'")
      # The only origin other than this site is Google, for the sign-in form's redirect.
      expect(csp.scan(%r{https://[^\s;]+}).uniq).to eq([ "https://accounts.google.com" ])
    end

    it "does not mistake a nonce that starts with // for an external resource" do
      generator = ->(_request) { "//AbCdEfGhIjKlMnOp==" }
      allow(Rails.application).to receive(:env_config)
        .and_wrap_original { |original| original.call.merge("action_dispatch.content_security_policy_nonce_generator" => generator) }
      sign_in_operator
      get "/"
      expect(response).to have_http_status(:ok)
      expect(csp).to include("'nonce-//AbCdEfGhIjKlMnOp=='")
      expect_page_within_csp("a page whose nonce starts with //")
    end

    it "finds every way a page could load from another origin, and leaves local and data: URLs and links alone" do
      external = [ %(<button formaction="https://x.example">), %(<video poster="//x.example/p.png">), %(<img srcset="/a.png 1x, https://x.example/b.png 2x">),
                   %(<a ping="https://x.example/p">ok</a>), %(<svg><image xlink:href="https://x.example/i.png"/></svg>), %(<base href="https://x.example/">),
                   %(<meta http-equiv="Refresh" content="0; url=https://x.example/">), %(<style>body { background: url("//x.example/b.png") }</style>),
                   %(<script src="HTTPS://x.example/s.js"></script>), %(<img src=" //x.example/a.png">), %(<img src="\\\\x.example/a.png">),
                   %(<link rel="preload" imagesrcset="wss://x.example/a">) ]
      external.each { |html| expect(loaded_urls(Nokogiri::HTML(html))).to include(match(other_origin)), html }
      local = %(<img src="/logo.svg"><img src="data:image/png;base64,AA=="><a href="https://example.com/docs">docs</a><form action="/hosts"></form>)
      expect(loaded_urls(Nokogiri::HTML(local)).grep(other_origin)).to be_empty
    end

    it "uses a different nonce on each request" do
      nonces = Array.new(2) { get("/sign_in") && csp[/'nonce-([^']+)'/, 1] }
      expect(nonces.uniq.size).to eq(2)
    end

    it "gives every inline script and style in the page the nonce, and has no inline handlers or style attributes" do
      sign_in_operator
      dashboard_pages.each do |path|
        get path
        expect_page_within_csp(path)
      end
    end

    it "keeps the second-factor pages that show a key, recovery codes, or the code box within it too (P3-S09)" do
      sign_in_operator
      get "/settings/second-factor/setup"
      expect(page.at_css("svg.qr")).to be_present
      expect_page_within_csp("the key")
      post "/settings/second-factor/setup", params: { second_factor_code: totp_code(page.at_css("#totp_key").text.delete(" ")) }
      expect(page.css("#recovery_codes li").size).to eq(10)
      expect_page_within_csp("the recovery codes")
      [ "/settings/second-factor", "/settings/second-factor/recovery-codes/new" ].each do |path|
        get path
        expect(response).to have_http_status(:ok)
        expect_page_within_csp(path)
      end
      post "/settings/second-factor/verify", params: { second_factor_code: "000000" }
      expect(page.at_css(".stepup input[name=second_factor_code]")).to be_present
      expect_page_within_csp("the code box")
    end

    it "keeps every step of the create-task flow, its refusals, and the batch page within it too (P3-S08)" do
      sign_in_operator
      operator = Operator.find_by!(email: "operator@example.com")
      enrol_second_factor(operator)
      allow_restart("nginx.service")
      hosts = Array.new(4) { task_host(tags: %w[web]) }
      [ "/tasks/new", "/tasks/new/parameters?type=restart_service", "/tasks/new/targets?type=restart_service&parameters[service]=nginx.service&by=tag&tag=web",
        "/tasks/new/targets?type=restart_service&parameters[service]=nginx.service&by=hosts", "/tasks/new/confirm?type=restart_service&parameters[service]=nginx.service&target[tag]=web",
        "/tasks/new/targets?type=restart_service&parameters[service]=nothing.service" ].each do |path|
        get path
        expect(response.status).to eq(200).or(eq(422)), "GET #{path}"
        expect_page_within_csp(path)
      end
      post "/tasks", params: { type: "restart_service", parameters: { service: "nginx.service" }, target: { tag: "web" }, second_factor_code: "000000" }
      expect(page.at_css("#create_task input[name=confirmation]")).to be_present
      expect_page_within_csp("the confirmation, refused")
      post "/tasks", params: { type: "run_shell" }
      expect_page_within_csp("a refused creation")
      get "/tasks/batches/#{create_task_batch(hosts).batch.id}"
      expect_page_within_csp("the batch page")
    end

    it "keeps the task list, task pages, batch progress, the cancel confirmations, and the host's Tasks tab within it too (P3-DASH-TASKS)" do
      sign_in_operator
      enrol_second_factor(Operator.find_by!(email: "operator@example.com"))
      hosts = Array.new(3) { task_host }
      result = create_task_batch(hosts, type: "apply_package_updates")
      done, running, waiting = result.tasks
      [ done, running ].each do |task|
        task.claim!(actor: task.host, lease_expires_at: 5.minutes.from_now)
        task.start!(actor: task.host, lease_expires_at: 1.hour.from_now)
      end
      done.succeed!(actor: done.host, exit_status: 0, output: "<b>done</b>\n")
      [ "/tasks", "/tasks?state=problem", "/tasks/#{done.id}", "/tasks/#{running.id}", "/tasks/#{waiting.id}", "/tasks/batches/#{result.batch.id}",
        "/tasks/#{running.id}/cancel", "/tasks/#{waiting.id}/cancel", "/tasks/batches/#{result.batch.id}/cancel", "/hosts/#{done.host_id}/tasks" ].each do |path|
        get path
        expect(response).to have_http_status(:ok), "GET #{path}"
        expect_page_within_csp(path)
      end
      post "/tasks/#{waiting.id}/cancel", params: { second_factor_code: "000000" }
      expect(response).to have_http_status(:forbidden)
      expect_page_within_csp("a refused cancel")
      get "/tasks/#{done.id}/output"
      expect(response.media_type).to eq("text/plain")
      expect(response.headers["X-Content-Type-Options"]).to eq("nosniff")
    end

    it "keeps Turbo and Stimulus loadable: the importmap pins only this site's own files" do
      get "/sign_in"

      importmap = JSON.parse(page.at_css('script[type="importmap"]').text)
      expect(importmap["imports"].keys).to include("@hotwired/turbo-rails", "@hotwired/stimulus", "application")
      expect(importmap["imports"].values).to all(start_with("/assets/"))
      expect(page.at_css('script[type="module"]').text).to include('import "application"')
    end
  end

  describe "CSRF protection" do
    # Tests run without forgery protection; switch it on once signed in (signing in is itself a token-less POST).
    after do
      ActionController::Base.allow_forgery_protection = false
      OmniAuth.config.test_mode = true
    end

    def enforce_csrf = (ActionController::Base.allow_forgery_protection = true)

    def state_changing_dashboard_routes
      Rails.application.routes.routes.filter_map do |route|
        controller = route.defaults[:controller]
        verb = route.verb.presence&.split("|")&.first
        next if controller.nil? || controller.start_with?("rails/") || controller == "health"
        next if verb.nil? || verb == "GET"
        # Controllers with no cookie session, and so no CSRF to forge (the agent API and the operator API, which take a
        # bearer credential), by what they are rather than by name, so a cookie controller cannot hide under a prefix.
        next if "#{controller}_controller".camelize.constantize <= ActionController::API

        { name: "#{controller}##{route.defaults[:action]}", verb: verb.downcase.to_sym, path: route.path.spec.to_s.sub("(.:format)", "").gsub(/[:*]\w+/, "1") }
      end
    end

    it "carries a token in every form the dashboard shows" do
      sign_in_operator
      enforce_csrf
      forms = 0
      dashboard_pages.each do |path|
        get path
        page.css("main form, header form").each do |form|
          forms += 1
          next if form["method"].casecmp?("get")

          expect(form.at_css('input[name="authenticity_token"]')).to be_present, "form #{form['action']} on #{path} has no CSRF token"
        end
      end
      expect(forms).to be > 5
    end

    it "refuses every state-changing dashboard route that arrives without a token, other than the OAuth and sign-out routes it explains" do
      sign_in_operator
      enforce_csrf
      routes = state_changing_dashboard_routes.reject { |route| route[:name].start_with?("sessions#") }
      expect(routes.pluck(:name)).to include("settings#update", "host_actions#retire", "approvals#approve", "agent_releases#import")
      routes.each do |route|
        public_send(route[:verb], route[:path])
        expect(response).to have_http_status(:unprocessable_content), "#{route[:verb].upcase} #{route[:path]} (#{route[:name]}) accepted a request without a CSRF token (got #{response.status})"
      end
    end

    it "starts the Google sign-in with a POST that needs a token (omniauth-rails_csrf_protection)" do
      enforce_csrf
      OmniAuth.config.test_mode = false
      get "/auth/google_oauth2"
      expect(response).to have_http_status(:not_found).or have_http_status(:method_not_allowed)
      post "/auth/google_oauth2"
      expect(response.location.to_s).not_to include("accounts.google.com")
    end
  end

  describe "the session cookie" do
    it "is HttpOnly and SameSite=Lax" do
      sign_in_operator

      cookie = response.headers["Set-Cookie"].to_s
      get "/"
      cookie = [ cookie, response.headers["Set-Cookie"].to_s ].join("\n")
      expect(cookie).to match(/_fleet_cmdb_session=/i)
      session_cookie = cookie.lines.find { |line| line.start_with?("_fleet_cmdb_session=") }
      expect(session_cookie).to match(/httponly/i)
      expect(session_cookie).to match(/samesite=lax/i)
    end

    it "is Secure in production, where every request is over TLS" do
      production = ActiveSupport::EnvironmentInquirer.new("production")
      allow(Rails).to receive(:env).and_return(production)
      load Rails.root.join("config/initializers/session_store.rb")
      expect(Rails.application.config.session_options).to include(key: "_fleet_cmdb_session", secure: true, httponly: true, same_site: :lax)
    ensure
      RSpec::Mocks.space.proxy_for(Rails).reset
      load Rails.root.join("config/initializers/session_store.rb")
    end

    it "is not Secure in development and test, where there is no TLS" do
      expect(Rails.application.config.session_options).to include(secure: false, httponly: true, same_site: :lax)
    end
  end

  describe "host allowlist" do
    it "answers a request for any other Host with an empty 404" do
      host! "evil.example.com"
      get "/sign_in"
      expect(response).to have_http_status(:not_found)
      expect(response.body).to be_empty
    end
  end
end
