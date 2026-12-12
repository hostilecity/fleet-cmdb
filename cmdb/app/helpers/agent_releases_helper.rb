# The install commands (P1-D08, #181) and release display helpers. Every command is built from one AgentRelease, so
# the URLs and the version on the page always belong to the same release. The binary is checked against the release
# signature, with the public key from the repository on GitHub, never against anything this server says. The flags
# are those of `fleet-agent install` (agent/src/install/mod.rs, INSTALL_USAGE).
module AgentReleasesHelper
  # The file names the commands save the binary, its signed manifest, the manifest's signature, and the release
  # public key as. The signature is named as minisign looks for it (the manifest's name plus .minisig).
  INSTALL_FILE = "fleet-agent".freeze
  INSTALL_MANIFEST_FILE = "fleet-agent.manifest.json".freeze
  INSTALL_SIGNATURE_FILE = "#{INSTALL_MANIFEST_FILE}.minisig".freeze
  INSTALL_KEY_FILE = "fleet-release-key.pub".freeze
  # The file the download command writes the server's certificate authority to, when curl needs it (ADR 0024).
  INSTALL_CA_FILE = "fleet-server-ca.pem".freeze
  # The packages the commands use: both are in Debian 13, and in Ubuntu 26.04 LTS (curl in main, minisign in
  # universe, UB-SPIKE 2026-12-08).
  INSTALL_PACKAGES = %w[curl minisign].freeze
  # apt waits up to 10 minutes for dpkg's lock instead of failing at once: on a fresh VM, the distribution's own
  # apt-daily and unattended-upgrades runs (on by default on Ubuntu, baseline B5) may hold it when the person or
  # cloud-init installs (review of #419). apt-get update in apt 2.8 (measured) does not wait for its own lists lock
  # this way, only install does.
  INSTALL_APT = "apt-get -o DPkg::Lock::Timeout=600".freeze
  # Shown where a pre-registered host's token goes. Not a valid token, so a command copied without
  # replacing it fails on the VM before contacting the server.
  TOKEN_PLACEHOLDER = "<one-time token>".freeze

  # `sudo -k` makes sudo forget the password again, so a sudo hidden in a later pasted command cannot reuse the cached
  # credentials: the download and check steps never need root, and such a sudo would ask for the password. It does not
  # stop a hidden shell function named sudo from catching the password at step 4; comparing what was pasted with the
  # guide is the control for that (threat model C16).
  def install_tools_command(sudo: true)
    return "#{INSTALL_APT} update && #{INSTALL_APT} install -y #{INSTALL_PACKAGES.join(' ')}" unless sudo

    "sudo #{INSTALL_APT} update && sudo #{INSTALL_APT} install -y #{INSTALL_PACKAGES.join(' ')} && sudo -k"
  end

  # Into a new private directory (mktemp -d makes it mode 0700), so no other user can swap a file between the check
  # and the install, and no file of an earlier attempt is reused. Then the binary, its manifest, and the manifest's
  # signature, from this server. With a server certificate from a certificate authority curl does not know
  # (Cloudflare's Origin CA, ADR 0024), the command first fetches that authority's certificate from agent/trust in
  # the repository on GitHub, at the release's tag, and gives it to curl, so the download is verified without
  # changing the VM's trust store and without a block of text from this server to inspect. Nothing here is trusted
  # because of where it came from: the check command (below) is what vouches for the binary.
  def install_download_command(release, directory: true)
    root = Rails.configuration.x.server_tls_root_file
    curl = root ? "curl -fL --cacert #{INSTALL_CA_FILE}" : "curl -fL"
    downloads = { INSTALL_FILE => "binary", INSTALL_MANIFEST_FILE => "manifest", INSTALL_SIGNATURE_FILE => "signature" }
      .map { |file, what| "#{curl} -o #{file} #{Releases.download_url(release.version, what)}" }
    [ (%(cd "$(mktemp -d)") if directory),
      ("curl -fsSL -o #{INSTALL_CA_FILE} #{Releases.source_url(release.version, "agent/trust/#{root}")}" if root),
      *downloads ].compact.join("\n")
  end

  # The release public key, from the repository on GitHub at the release's tag, not from this server (#181).
  def install_key_command(release)
    "curl -fsSL -o #{INSTALL_KEY_FILE} #{Releases.public_key_url(release.version)}"
  end

  # Checks the manifest's signature with that key, then the binary against the SHA-256 in the manifest minisign has
  # just verified (-o prints the verified manifest, and nothing if the signature does not verify). The pattern is the
  # whole manifest, in the release workflow's fixed one-line format (agent/scripts/release-manifest.sh), with this
  # release's version and target written in: a manifest of any other release, even one signed with the same key,
  # yields no checksum line (review of #219: an older signed release served under this release's URLs). Any failure,
  # including a wrong key, a changed manifest, another release, or a changed binary, makes sha256sum fail, so the
  # pipeline's status is the check's, with or without `set -e`: it prints "fleet-agent: OK" only for this release.
  def install_check_command(release)
    manifest = %({"format":"#{Releases::MANIFEST_FORMAT}","version":"#{release.version}","target":"#{release.target}","sha256":")
    pattern = "^#{sed_literal(manifest)}\\([0-9a-f]\\{64\\}\\)\",\"size\":[0-9]*}$"
    %(minisign -V -p #{INSTALL_KEY_FILE} -m #{INSTALL_MANIFEST_FILE} -o | sed -n 's/#{pattern}/\\1  #{INSTALL_FILE}/p' | sha256sum -c)
  end

  # text as a basic regular expression matching itself, inside s/…/…/ in single quotes. Versions and targets hold
  # only letters, digits, ".", "-", and "_" (SemVer, Releases.valid_version?), and the format a "/".
  def sed_literal(text) = text.gsub(/[.\/\[\]*^$\\]/) { |char| "\\#{char}" }

  # What a passing check prints: minisign's two lines (with the release's own trusted comment), then sha256sum's.
  def install_check_output(release)
    "Signature and comment signature verified\nTrusted comment: #{release.trusted_comment}\n#{INSTALL_FILE}: OK"
  end

  # How many times, and how many seconds apart, the scripted install (cloud-init, the VM test) runs apt-get update.
  INSTALL_UPDATE_TRIES = 10
  INSTALL_UPDATE_WAIT = 30

  # The tools command for a script, as root (cloud-init's runcmd, a template, the VM test): the same packages and the
  # same lock wait, but apt-get update is run again, at most INSTALL_UPDATE_TRIES times INSTALL_UPDATE_WAIT seconds
  # apart, until it succeeds. DPkg::Lock::Timeout makes apt-get install wait for dpkg's lock, but in apt 2.8
  # (measured) not apt-get update for the lists lock, which the system's own apt-daily run may hold on a fresh VM
  # (review of #419). Any failure is tried again, a busy apt being the likely one; after the last try the script
  # stops with the reason, before anything is downloaded. One line, so cloud-init's `sh -ec` stops on its exit 1.
  def install_tools_script
    tries = INSTALL_UPDATE_TRIES
    "i=0; until #{INSTALL_APT} update; do i=$((i + 1)); " \
      "[ \"$i\" -lt #{tries} ] || { echo \"apt-get update failed #{tries} times; another apt run may hold /var/lib/apt/lists/lock, or the VM cannot reach its package mirror\" >&2; exit 1; }; " \
      "echo \"apt-get update failed (apt may be busy); trying again in #{INSTALL_UPDATE_WAIT} s ($i of #{tries})\" >&2; sleep #{INSTALL_UPDATE_WAIT}; " \
      "done && #{INSTALL_APT} install -y #{INSTALL_PACKAGES.join(' ')}"
  end

  def install_run_command(sudo: true)
    "chmod +x #{INSTALL_FILE} && #{'sudo ' if sudo}./#{INSTALL_FILE} install --server #{Releases.agent_server_url}"
  end

  def install_token_command(sudo: true)
    "#{install_run_command(sudo:)} --token-stdin"
  end

  # cloud-init runs commands as root, from /, so the script works in /root and there is no sudo. curl and
  # minisign are installed by the script's first line, install_tools_script, which waits for apt's locks (cloud-init's
  # packages module does not say it waits; review of #419).
  #
  # The steps are one `sh -ec` script, not one runcmd entry each: cloud-init joins runcmd entries into a plain
  # #!/bin/sh script without `set -e`, so a failed check would not stop it, and the unverified download
  # would then run as root (review of #74). With -e, any failing step stops the script before the binary runs.
  def install_cloud_init(release, token: TOKEN_PLACEHOLDER)
    script = install_cloud_init_script(release, token:).flat_map { |command| command.split("\n") }.map { |line| "      #{line}\n" }.join
    "#cloud-config\nruncmd:\n  - - sh\n    - -ec\n    - |\n#{script}"
  end

  def install_cloud_init_script(release, token: TOKEN_PLACEHOLDER)
    [ install_tools_script,
      "cd /root",
      install_download_command(release, directory: false),
      install_key_command(release),
      install_check_command(release),
      "chmod +x #{INSTALL_FILE}",
      "FLEET_ENROLLMENT_TOKEN='#{token}' ./#{INSTALL_FILE} install --server #{Releases.agent_server_url} --quiet" ]
  end

  # The installer's approval block, as it prints it (agent/src/install/ui.rs, Ui::approval), with an example
  # code.
  def install_approval_example
    pad = " " * 6
    code = "WDJB-MJHT"
    [ "#{pad}An operator must approve this VM in the dashboard. Open this page, signed in:", "",
      "#{pad}    #{OnboardingRequest.verification_uri}/#{code}", "",
      "#{pad}and check that it shows this code:", "",
      "#{pad}    #{code}", "",
      "#{pad}The request expires in #{OnboardingRequest.config.ttl.in_minutes.to_i} minutes. Press Ctrl-C to cancel; nothing is enrolled until it is approved." ].join("\n")
  end

  def release_key_label(release)
    "#{release.key_role} key #{release.key_id}"
  end

  IMPORT_STATES = {
    "queued" => [ "Queued", "awaiting" ],
    "running" => [ "Importing", "awaiting" ],
    "imported" => [ "Imported", "online" ],
    "refused" => [ "Refused", "offline" ],
    "failed" => [ "Failed", "offline" ]
  }.freeze

  def import_state_lamp(import)
    label, lamp = IMPORT_STATES.fetch(import.state)
    tag.span(label, class: [ "lamp", lamp ])
  end
end
