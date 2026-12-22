# The Advisory data sources page (P2-D06, FR-2.4; approved mockups data-sources.html, data-sources-stale.html,
# data-sources-import.html, and the refresh and full import confirmations in dialogs.html): where vulnerability
# data comes from and how fresh it is, "Refresh now" with its cool-down (P2-S15), and uploading an advisory
# file (P2-S10), and the Debian Security Tracker's panel (P2-D08, TriageDataSources). Every change is audited with the signed-in operator as actor, by Advisories::ManualRefresh,
# this controller (the upload), and Advisories::Import (its outcome).
#
# An upload is imported in the background (owner decision on #129): the file, at most MAX_UPLOAD_BYTES (the
# server's request body limit, config/puma.rb), is stored with its queued import in one transaction
# (AdvisoryUpload), AdvisoryUploadImportJob imports it, and the result page refreshes itself until it is done.
# At most AdvisoryUpload::MAX_PENDING uploads are stored at once. A larger archive is imported with
# bin/rails advisories:import.
class DataSourcesController < ApplicationController
  MAX_UPLOAD_BYTES = AdvisoryUpload::MAX_BYTES
  # How often the result page of an import in progress refreshes itself.
  PROGRESS_REFRESH_SECONDS = 2
  PENDING_LOCK_KEY = "advisories.upload".freeze
  # The multipart framing and the form's other fields around the file.
  MAX_BODY_BYTES = MAX_UPLOAD_BYTES + 64.kilobytes
  EXTENSIONS = %w[.json .zip].freeze
  # A full tar.xz archive (Canonical's osv-all.tar.xz, about 67 MB) is imported on the server, never uploaded (UB-OSV).
  TAR_XZ = /\.(tar\.xz|txz|xz)\z/i

  # Before sign-in and CSRF checks, which would parse the multipart body.
  prepend_before_action :limit_upload_size, only: :upload

  def show
    load_page
  end

  # GET /data-sources/refresh?feed=ubuntu: the confirmation, naming the feed and its URL (UB-OSV; Debian's without a
  # feed). While the feed's cool-down runs its button is disabled, so this only sends the operator back to it.
  def confirm_refresh
    @feed = requested_feed
    sources = AdvisoryDataSources.new
    return redirect_to(data_sources_path, alert: not_configured(@feed)) unless @feed.configured?
    return redirect_to(data_sources_path(anchor: helpers.feed_anchor(@feed.key))) if sources.refresh_allowed_at(@feed.key)

    @source = @feed.source
    @triage = Advisories::ManualRefresh.chains_triage?(@feed.key)
    @signals = [ Signals::KEV, Signals::EPSS ].any? { |signal| Signals.url_for(signal) }
  end

  # POST /data-sources/refresh. The server decides: a second refresh within the cool-down is refused here, with
  # the time it is next allowed, even if the page that sent it was drawn before the first.
  def refresh
    feed = requested_feed
    result = Advisories::ManualRefresh.request!(actor: current_operator, feed: feed.key)
    if result.accepted?
      redirect_to data_sources_path(anchor: helpers.feed_anchor(feed.key)),
                  notice: "#{feed.name} advisory refresh started. The download and import can take several minutes; the result appears under Recent imports." \
                          "#{" #{DebianTriage::Trackers.label(feed.key)}'s triage is refreshed right after it." if result.triage}" \
                          "#{' The exploitation signals (CISA KEV, FIRST EPSS) are refreshed after it too.' if result.signals}"
    else
      redirect_to data_sources_path(anchor: helpers.feed_anchor(feed.key)),
                  alert: "Refresh refused: a #{feed.name} advisory refresh started less than #{helpers.cooldown_words} ago. " \
                         "It is available again at #{helpers.utc_clock(result.next_allowed_at)}."
    end
  rescue Advisories::ManualRefresh::NotConfigured
    redirect_to data_sources_path, alert: not_configured(feed)
  end

  # POST /data-sources/upload: store an OSV .json file or a .zip archive of them, queue its import, and show its
  # progress.
  def upload
    file = params[:advisory_file]
    return refuse("Choose an advisory file to upload.") unless file.is_a?(ActionDispatch::Http::UploadedFile)

    @name = upload_name(file)
    if @name.match?(TAR_XZ)
      return refuse("A tar.xz archive, such as Canonical's osv-all.tar.xz, is imported on the server: bin/rails advisories:import FEED=ubuntu FILE=#{@name}, or through the scheduled Ubuntu feed.")
    end
    return refuse("Upload an OSV .json file or a .zip archive of them.") unless EXTENSIONS.include?(File.extname(@name).downcase)
    return refuse("The file is larger than #{MAX_UPLOAD_BYTES / 1.megabyte} MiB. Import a larger archive on the server with bin/rails advisories:import.") if file.size > MAX_UPLOAD_BYTES

    @full = params[:full] == "1"
    # A full import can mark advisories withdrawn and so resolve findings: it needs the confirmation's own button.
    return refuse("Confirm the full import, or clear Full import to import without withdrawing.", field: :full) if @full && params[:confirm_full] != "1"

    import = store_upload(file)
    return refuse("#{AdvisoryUpload::MAX_PENDING} uploads are already waiting to be imported. Wait for one to finish, then upload again.") unless import

    AdvisoryUploadImportJob.perform_later(import.id)
    redirect_to advisory_import_path(import)
  end

  # GET /data-sources/imports/:id: what one import did (data-sources-import.html).
  def import
    @import = AdvisoryImport.includes(:operator).find(params[:id])
    @withdrawals = refused_withdrawals(@import)
    @confirmable = @withdrawals.present? && confirmable?(@import)
  end

  # POST /data-sources/imports/:id/confirm-withdrawals: the second confirmation of a full import that was refused
  # for what it would withdraw (review of #129). The form names the counts per ecosystem; they must be the ones the
  # refusal recorded, and the box saying so must be ticked. An upload's kept file is then queued again as a new
  # import; a refused feed refresh downloads the feed again (Advisories::ManualRefresh.confirm_withdrawals!).
  # Either may withdraw at most those counts, and the confirmation is audited with them.
  def confirm_withdrawals
    refused = AdvisoryImport.find(params[:id])
    withdrawals = refused_withdrawals(refused)
    return redirect_to(advisory_import_path(refused), alert: "This import has no withdrawals to confirm.") if withdrawals.blank?

    named = params.permit(withdrawals: {}).fetch(:withdrawals, {}).to_h
    unless params[:confirm] == "1" && named == withdrawals.transform_values { |w| w["withdraw"].to_s }
      return redirect_to(advisory_import_path(refused), alert: "Tick the box that names the withdrawals to confirm them.")
    end

    return confirm_feed_withdrawals(refused) if refused.origin == "feed"

    import = requeue_confirmed(refused, withdrawals)
    return redirect_to(advisory_import_path(refused), alert: "The file is no longer stored, so it cannot be imported. Upload it again.") unless import

    AdvisoryUploadImportJob.perform_later(import.id)
    redirect_to advisory_import_path(import)
  end

  private

  def load_page
    @sources = AdvisoryDataSources.new
    @statuses = @sources.statuses
    @ecosystems = @sources.ecosystems
    @companions = @sources.companions # ADR 0036 Amendment 1: the Ubuntu Pro fixes, read with Ubuntu 26.04 LTS
    @feeds = @sources.feeds # UB-OSV: one panel per feed
    @imports = @sources.imports
    @failed_refreshes = @sources.failed_by_feed
    @trackers = TriageDataSources.panels # one panel per tracker (UB-TRACKERS): Debian's, and Ubuntu's once used
    @tracker = @trackers.first
    @signals = SignalDataSources.new # VT-D03 (#257): the KEV and EPSS panels
    @matching = EvaluationRun.shown_for_advisories # #197: progress of re-matching after an import
    @backports = @sources.backports # #274, #304: the releases backports are built from, with their freshness
  end

  def refuse(message, field: :advisory_file)
    @upload_error = { field => message }
    load_page
    render :show, status: :unprocessable_content
  end

  # The file's own name, without a client's path, as the import stores and shows it (never trusted as a path).
  def upload_name(file)
    name = file.original_filename.to_s.dup.force_encoding(Encoding::UTF_8).scrub("?").tr("\\", "/").split("/").last
    Advisories::Record.clean_text(name, 200) || "upload"
  end

  # What a refused guarded full import would have withdrawn, per ecosystem, or nil.
  def refused_withdrawals(import)
    withdrawals = import.counts["would_withdraw"] if import.state == "held_back"
    withdrawals.presence if withdrawals.is_a?(Hash)
  end

  # Whether the refusal can still be confirmed: an upload's file is still stored, or a feed refusal was not
  # confirmed yet and its own feed is configured.
  def confirmable?(import)
    if import.origin == "feed"
      !import.counts["confirmed_at"] && Advisories::Feeds.for(import.feed || "debian").configured?
    else
      AdvisoryUpload.where(advisory_import_id: import.id).where("expires_at > ?", Time.current).exists?
    end
  end

  # The feed a refresh request names (params[:feed]); Debian's when it names none or an unknown one.
  def requested_feed = Advisories::Feeds.for(Advisories::Feeds.key?(params[:feed]) ? params[:feed] : "debian")

  def not_configured(feed)
    "The #{feed.name} advisory feed is not configured on the server (#{feed.setting} is empty), so there is nothing to refresh. Upload a file instead."
  end

  def confirm_feed_withdrawals(refused)
    attempt = Advisories::ManualRefresh.confirm_withdrawals!(actor: current_operator, refused:)
    return redirect_to(advisory_import_path(refused), alert: "This refusal was confirmed already.") unless attempt

    redirect_to data_sources_path(anchor: "imps"),
                notice: "Refresh started with the confirmed withdrawals. The download and import can take several minutes; the result appears under Recent imports."
  rescue Advisories::ManualRefresh::NotConfigured
    redirect_to data_sources_path, alert: not_configured(Advisories::Feeds.for(refused.feed || "debian"))
  end

  # The confirmed import, queued with its file moved to it from the refused one; nil when the file is gone.
  def requeue_confirmed(refused, withdrawals)
    AdvisoryImport.transaction do
      upload = AdvisoryUpload.without_data.lock.where("expires_at > ?", Time.current).find_by(advisory_import_id: refused.id)
      next nil unless upload

      now = Time.current
      allowed = withdrawals.transform_values { |w| w["withdraw"].to_i }
      import = AdvisoryImport.create!(origin: "file", source: refused.source, full: true, operator: current_operator, state: "queued", started_at: now)
      upload.update!(advisory_import: import, allowed_withdrawals: allowed, expires_at: now + AdvisoryUpload::LIFETIME)
      Audit.record(actor: current_operator, action: Audit::Actions::ADVISORY_WITHDRAWALS_CONFIRMED, target: import,
                   changes: { "source" => refused.source, "refused_import_id" => refused.id, "withdrawals" => allowed })
      import
    end
  end

  # The queued import and its stored file, in one transaction, audited; nil when MAX_PENDING uploads are stored
  # already. The count is taken under a lock, so uploads sent together cannot pass it.
  def store_upload(file)
    AdvisoryImport.transaction do
      AdvisoryImport.connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{AdvisoryImport.connection.quote(PENDING_LOCK_KEY)}))")
      next nil if AdvisoryUpload.count >= AdvisoryUpload::MAX_PENDING

      now = Time.current
      import = AdvisoryImport.create!(origin: "file", source: @name, full: @full, operator: current_operator, state: "queued", started_at: now)
      AdvisoryUpload.create!(advisory_import: import, operator: current_operator, filename: @name, byte_size: file.size,
                             data: File.binread(file.path), created_at: now, expires_at: now + AdvisoryUpload::LIFETIME)
      Audit.record(actor: current_operator, action: Audit::Actions::ADVISORY_UPLOADED, target: import,
                   changes: { "source" => @name, "full" => @full, "bytes" => file.size })
      import
    end
  end

  # As on the Agents page's upload (AgentReleasesController): a body without a length, or longer than the limit,
  # is refused before it is parsed.
  def limit_upload_size
    length = request.get_header("CONTENT_LENGTH").to_s
    return render(plain: "The upload needs a Content-Length.", status: :length_required) unless length.match?(/\A\d+\z/)
    return if length.to_i <= MAX_BODY_BYTES

    render plain: "The upload is larger than #{MAX_UPLOAD_BYTES / 1.megabyte} MiB. Import a larger archive on the server with bin/rails advisories:import.",
           status: :content_too_large
  end
end
