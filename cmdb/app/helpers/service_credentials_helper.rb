# Words and labels for service credentials (OP-CREDS #346, mockup docs/mockups/operator-api/service-credentials.html).
module ServiceCredentialsHelper
  # What each scope allows, as the create form and the list explain it (ADR 0033, "What").
  SCOPE_DESCRIPTIONS = {
    "hosts:preregister" => "Pre-register new hosts and receive their one-time enrollment tokens; issue a new token for its own pending hosts that never enrolled.",
    "hosts:read" => "Read a host's enrollment state, liveness, agent version, first and last seen, and tags. Never the machine identifier.",
    "compliance:read" => "Read a host's CIS-aligned summary and its vulnerability bucket counts.",
    "hosts:reenroll" => "Re-enroll its own active hosts. If this credential leaks, whoever holds it can take over the identity of the active hosts it created.",
    "hosts:retire" => "Retire its own hosts, which also revokes their agents. Retiring cannot be undone."
  }.freeze

  EXPIRY_LABELS = { "90d" => "90 days", "1y" => "1 year", "never" => "Never" }.freeze

  # A scope's name, marked when it is high risk.
  def credential_scope(scope)
    return tag.span(scope, class: "mono") unless ServiceCredential::HIGH_RISK_SCOPES.include?(scope)

    safe_join([ tag.span(scope, class: "mono"), tag.span("High risk", class: "cred-tag risk") ], " ")
  end

  def credential_scopes(credential)
    tag.ul(safe_join(credential.scopes.map { |scope| tag.li(credential_scope(scope)) }), class: "scope-list")
  end

  def credential_state(credential, now = Time.current)
    state = credential.state(now)
    tag.span(state.capitalize, class: "cred-tag #{state}")
  end

  # "Never expires" is always a visible label, never a blank or a dash, so it stands out (owner, 2026-12-04).
  def credential_expiry(credential, now = Time.current)
    if credential.never_expires? then tag.span("Never expires", class: "cred-tag never")
    elsif credential.expired?(now) then "Expired #{utc(credential.expires_at)}"
    else
      days = credential.days_left(now)
      safe_join([ tag.span("expires in #{pluralize(days, 'day')}", class: ("cred-tag expired" if credential.expiring_soon?(now))),
                  tag.span(" (#{credential.expires_at.utc.strftime('%Y-%m-%d')})", class: "muted") ])
    end
  end

  def credential_last_used(credential)
    return tag.span("Never used", class: "muted") unless credential.last_used_at

    safe_join([ utc(credential.last_used_at), " from ", tag.span(credential.last_used_from || "an unknown address", class: "mono") ])
  end
end
