# Service credentials from a shell on the server (OP-CREDS #346, ADR 0033): the first credential, and revoking or
# replacing one when the dashboard or Cloudflare Access cannot be reached. Audited with the system actor; a credential
# made here shows "command line" as its creator. No second factor: these need a shell on the server. The secret is
# printed once, to standard output only, and never logged.
# Rake files load before the app, so the descriptions name the scopes and expiries as text; the tasks check them against
# ServiceCredential::SCOPES and ::EXPIRIES.
namespace :service_credentials do
  desc "Create a service credential and print its secret once: NAME=... SCOPES=hosts:preregister,hosts:read,compliance:read,hosts:reenroll,hosts:retire EXPIRES_IN=90d|1y|never (default 90d)"
  task create: :environment do
    scopes_list = ServiceCredential::SCOPES.join(",")
    expiries = ServiceCredentialsTask.expiries
    name = ENV.fetch("NAME") { abort "Usage: bin/rails service_credentials:create NAME=\"VM console\" SCOPES=hosts:preregister,hosts:read [EXPIRES_IN=#{expiries}]" }
    scopes = ENV.fetch("SCOPES", "").split(",").map(&:strip).compact_blank
    expiry = ENV.fetch("EXPIRES_IN", ServiceCredential::DEFAULT_EXPIRY)
    issued = ServiceCredentials.create!(name:, scopes:, expiry:, actor: Audit::SYSTEM)
    ServiceCredentialsTask.print_secret(issued, "Created")
  rescue ServiceCredentials::Invalid => e
    abort "Not created: #{e.errors.values.to_sentence} Scopes: #{scopes_list}. EXPIRES_IN: #{expiries}."
  end

  desc "Revoke a service credential at once: KEY_ID=svc_..."
  task revoke: :environment do
    credential = ServiceCredentialsTask.find!
    if ServiceCredentials.revoke!(credential, actor: Audit::SYSTEM)
      puts "Revoked #{credential.name} (#{credential.key_id}). It stopped working at once."
    else
      puts "#{credential.name} (#{credential.key_id}) was already revoked."
    end
  end

  desc "Replace a service credential: a new secret, same name and scopes, its hosts move, the old one is revoked: KEY_ID=svc_... EXPIRES_IN=90d|1y|never"
  task replace: :environment do
    expiries = ServiceCredentialsTask.expiries
    credential = ServiceCredentialsTask.find!
    expiry = ENV.fetch("EXPIRES_IN", ServiceCredential::DEFAULT_EXPIRY)
    abort "EXPIRES_IN must be one of #{expiries}." unless ServiceCredential::EXPIRIES.key?(expiry)

    # From a shell the move runs to the end here, in batches: no time budget, no job.
    replace = ServiceCredentials::Replace.new(credential, expiry:, actor: Audit::SYSTEM, budget: nil)
    issued = replace.call
    puts "The old secret (#{credential.key_id}) stopped working at once; #{replace.hosts_to_move} #{'host'.pluralize(replace.hosts_to_move)} moved to the new one."
    ServiceCredentialsTask.print_secret(issued, "Replaced with")
  rescue ServiceCredentials::ReplaceRefused => e
    abort "Not replaced: #{e.message}. Nothing was changed."
  end
end

# Helpers for the tasks above.
module ServiceCredentialsTask
  module_function

  def expiries = ServiceCredential::EXPIRIES.keys.join("|")

  def find!
    key_id = ENV.fetch("KEY_ID") { abort "Usage: KEY_ID=svc_... (the key id is on Settings, Service credentials)" }
    ServiceCredential.find_by(key_id:) or abort "No service credential has key id #{key_id.to_s.gsub(/[^A-Za-z0-9_]/, '?').first(64)}."
  end

  def print_secret(issued, verb)
    credential = issued.record
    expires = credential.expires_at ? "expires #{credential.expires_at.utc.iso8601}" : "never expires (until revoked)"
    puts "#{verb} #{credential.name} (#{credential.key_id}), scopes #{credential.scopes.join(', ')}, #{expires}."
    puts "Secret, shown once (only a fingerprint is stored):"
    puts issued.plaintext
  end
end
