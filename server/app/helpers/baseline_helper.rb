# The words of a host's baseline (UB-DEVIATIONS #388; approved mockups ubuntu/baseline-panels.html, queue-vulns.html,
# build-packages.html and words.html), from BaselineEvaluation. Every value is an agent's and is escaped.
module BaselineHelper
  # The codes that change or qualify the Vulnerabilities tab's counts, which points at the panel for them (the words
  # table's "Deviation pointer, which codes"). kernel_not_matched has a notice of its own there.
  POINTER_CODES = %w[pro_services_incomplete pro_contract_expired apt_sources_outside_baseline snaps_installed].freeze

  # "Package sources" on a Debian host, which is held to nothing else, "Baseline" on any other.
  def baseline_heading(baseline) = baseline.os["id"].to_s.casecmp?("debian") ? "Package sources" : "Baseline"

  def baseline_matches(baseline)
    at = utc(baseline.dated_at)
    return safe_join([ "Matches the op-works baseline (as of ", at, ")." ]) if baseline.full?

    safe_join([ "Packages come only from #{baseline.distribution}'s archive and the allow-listed vendor repositories (as of ", at, ")." ])
  end

  # The host's Ubuntu Pro state: information, never a deviation of its own (ADR 0036 Amendment 1).
  def pro_state(baseline)
    return "Ubuntu Pro: not known." if baseline.pro_attached.nil?
    return "Ubuntu Pro: not attached." unless baseline.pro_attached

    services = baseline.pro_services
    if baseline.pro_expired?
      return "Ubuntu Pro: attached#{", #{services.to_sentence} listed" if services.any?}; contract expired #{baseline.pro_expires.iso8601}."
    end
    return "Ubuntu Pro: attached; services not known." unless baseline.pro_services_known?

    named = case services.size
    when 0 then "no ESM service"
    when 1 then "#{services.first} only"
    else services.to_sentence
    end
    "Ubuntu Pro: attached, #{named}. #{pro_expiry(baseline)}"
  end

  def pro_expiry(baseline)
    return "Contract expiry not known." if baseline.pro_expires_unread?

    baseline.pro_expires ? "Contract expires #{baseline.pro_expires.iso8601}." : "Contract expiry is not checked yet."
  end

  # The link to the panel from another tab, by the panel's name.
  def baseline_link(baseline, host)
    link_to(baseline_heading(baseline) == "Baseline" ? "See the baseline" : "See package sources", host_path(host, anchor: "baseline"))
  end

  # The ESM services whose fixes an item is about: those missing, or every one once the contract expired; none for another.
  def baseline_services(item) = item.code == "pro_contract_expired" ? Ecosystems::POCKETS : item.facts.fetch(:missing, [])

  # [what, means] of one item; means is nil where the words before it say it all. pro_fixes: how many of the
  # host's findings wait for baseline_services, nil when they are not counted (or not wanted).
  def baseline_words(item, baseline, agent_version: nil, pro_fixes: nil)
    facts = item.facts
    now = " (#{number_with_delimiter(pro_fixes)} now)" if pro_fixes
    case item.code
    when "apt_sources_outside_baseline"
      [ "Package sources outside the baseline (#{pluralize(facts[:entries].size, 'entry')}).",
        "Packages from these sources are not checked: " +
          (baseline.full? ? "Ubuntu's data covers only its archive's own pockets, and backports cannot be told apart by version." : "Debian's data covers only Debian's archive.") ]
    when "vendor_packages_untracked"
      named = facts[:packages].map { |repository, names| "#{repository.name} (#{repository.host}): #{names.join(', ')}." }
      [ "#{pluralize(facts[:packages].values.sum(&:size), 'package')} from allow-listed vendor repositories: vendor, not tracked.",
        "#{named.join(' ')} Their findings may be missing or wrong: the distribution's data does not describe these builds. This is a note, not a deviation." ]
    when "security_source_missing" then [ "No security update source is enabled.", nil ]
    when "kernel_track_hwe"
      [ "The kernel follows the HWE track (#{facts[:packages].join(', ')}).", "HWE kernels move to a new series during the release; a series this server does not know gets no kernel rule." ]
    when "kernel_not_matched"
      [ "Running kernel not recognised (#{facts[:release]}).", "This host runs a kernel this server does not recognise; its kernel findings may be incomplete." ]
    when "pro_services_incomplete"
      missing = facts[:missing].to_sentence
      [ "Ubuntu Pro is attached without #{missing}.", "Fixes from #{missing} cannot be installed on this host, so their findings stay in Needs attention#{now}. Enable #{missing} to install these fixes." ]
    when "pro_contract_expired"
      [ "The Ubuntu Pro contract expired on #{facts[:on].iso8601}.",
        "An expired contract counts as no ESM service: Pro fixes can no longer be installed, so this host is matched as a host without Ubuntu Pro and their findings are in Needs attention#{now}. Renew the contract to install them." ]
    when "livepatch_active"
      [ "Livepatch is on (state: #{facts[:state]}).", "Livepatch is not credited: kernel findings and the reboot stay until the new kernel boots. It is outside the baseline (op-works' Pro VMs are ESM only)." ]
    when "snaps_installed"
      [ "#{pluralize(number_with_delimiter(facts[:count]), 'snap')} installed.",
        "Packages from these sources are not checked: snaps are outside dpkg.#{' Livepatch ships as a snap, so a host with Livepatch also has snaps.' if baseline.find('livepatch_active')}" ]
    when "needrestart_not_list"
      [ "needrestart is not in list mode (effective mode: #{facts[:mode]}).",
        ("Services restart automatically after unattended upgrades, at a time no operator chose, including those the update task left listed." if facts[:mode].in?(%w[a ubuntu_auto])) ]
    when "auto_updates_off"
      [ "Automatic security updates are off.", "Security fixes no longer land within a day without an operator (the CIS-aligned check fails too)." ]
    else unknown_words(facts, baseline, agent_version)
    end
  end

  # What is not known, by why.
  def unknown_words(facts, baseline, agent_version)
    if facts[:old] then [ "Not known: no config report since #{facts[:old].utc.strftime('%Y-%m-%d %H:%M UTC')}.", nil ]
    elsif facts[:kernel] then [ "Not known: the running kernel has not been checked yet.", nil ]
    elsif (keys = facts[:not_reported])
      what = keys.size > 2 ? "#{keys.size} facts" : keys.to_sentence
      [ "Not known: #{what} #{keys.one? ? 'was' : 'were'} not reported.",
        "The agent#{" (#{agent_version})" if agent_version.present?} is older than the version that reports #{keys.size > 2 ? keys.to_sentence(last_word_connector: ' and ') : (keys.one? ? 'it' : 'them')}. " \
        "Update the agent; until then #{baseline.full? ? 'the baseline is' : 'package sources are'} not checked." ]
    else
      # The date too (owner, 2026-12-22, on #498): a host whose contract's end is not known does not count as a Pro one.
      needed = { "pro.services" => "its services", "pro.contract_expires" => "the contract's date" }.slice(*facts[:unreadable]).values if baseline.pro_attached
      no_credit = " Pro is attached, so no Pro fix is credited on this host until #{needed.to_sentence} can be read." if needed.present?
      [ "Not known: #{facts[:unreadable].to_sentence(last_word_connector: ' and ')} could not be read.", "The agent reported: #{facts[:reason].to_s.chomp('.')}.#{no_credit}" ]
    end
  end

  # The items the Vulnerabilities tab names above its counts.
  def baseline_pointers(baseline)
    return [] unless baseline

    baseline.items.select do |item|
      item.code.in?(POINTER_CODES) || (item.kind == :unknown && baseline.pro_attached && item.facts[:unreadable].to_a.any? { |key| key.start_with?("pro.") })
    end
  end

  # The line under a host's distribution in the fleet list, from the summary's state, or nil. A host outside the fleet
  # profile says that instead, and one that is not active has no baseline to follow.
  def baseline_line(host)
    return nil if host.enrollment_state != "active" || off_profile?(host)

    words = { BaselineEvaluation::STATES[:deviates] => "Deviates from the baseline", BaselineEvaluation::STATES[:unknown] => "Baseline not known" }[host.baseline_state]
    tag.span(words, class: "baseline-line") if words
  end

  # The Packages tab's line above the list, or nil without a vendor package.
  def vendor_note(baseline)
    vendor = baseline&.vendor_packages
    return nil if vendor.blank?

    one = vendor.one?
    safe_join([ "#{pluralize(number_with_delimiter(vendor.size), 'package')} #{one ? 'comes' : 'come'} from allow-listed vendor repositories (#{vendor.values.uniq.map(&:name).join(', ')}) and #{one ? 'is' : 'are'} marked ",
                vendor_mark, ". #{one ? 'It is' : 'They are'} matched like any package, but the distribution's data does not describe these builds, so #{one ? 'its' : 'their'} findings may be missing or wrong. ",
                link_to("Package sources", host_path(@host, anchor: "baseline")) ])
  end

  def vendor_mark = tag.span("vendor, not tracked", class: "vendor")
end
