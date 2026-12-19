# The fleet Risk page (VT-RISK-PAGE #263, VT-D07; approved mockup risk-overview.html), with the epic's VT-M5 rules:
#
# - The burn-down charts are inline SVG drawn on the server (no JavaScript, no inline style: the app's CSP), each with a
#   title, a description that says what the line does in words, and a table of every day under "Show the numbers"
#   (rule 8). Lines are told apart by dash pattern and a legend, never by colour alone. A day with no total (the job did
#   not run) breaks the line and says so in the table; days on which a run the operators did not cause changed buckets
#   are marked under the line and named in the table (rule 7).
# - Accepted risks are drawn inside Needs attention, as a share of it, never as handled.
# - No word here claims a host or the fleet is safe, secure, clean, or protected (rule 1).
module RiskHelper
  # Chart geometry, in the SVG's own units (it scales to its box).
  CHART = { width: 720, height: 220, left: 56, right: 700, top: 20, bottom: 186 }.freeze
  MARK_WORDS = { "advisories" => "an advisory import", "kev" => "a KEV import", "daily" => "the daily EPSS, Debian tracker and Ubuntu triage re-triage",
                 "all" => "a full re-triage" }.freeze

  # One series of a chart: its name, CSS class (its dash pattern), and value per daily total.
  Series = Data.define(:name, :css, :value)

  # The burn-down figure: caption, SVG, legend, and the numbers. days: VulnerabilityDailyTotal rows, oldest first, from
  # first_day to last_day (inclusive); series: Series, the first the main one.
  def burndown(id:, caption:, sub:, title:, series:, days:, first_day:, last_day:, legend: false)
    by_day = days.index_by(&:day)
    tag.figure(class: "chart", "aria-labelledby": "#{id}_cap", id:) do
      safe_join([
        tag.figcaption(safe_join([ caption, " ", tag.span(sub, class: "sub") ]), id: "#{id}_cap"),
        (days.empty? ? tag.p("No daily totals yet: the first is written just after midnight UTC.", class: "state-note", id: "#{id}_empty") : burndown_svg(id:, title:, series:, by_day:, first_day:, last_day:)),
        (tag.ul(safe_join(series.map { |s| tag.li(s.name, class: s.css) }), class: "legend") if legend && days.any?),
        (burndown_table(id:, title:, series:, by_day:, last_day:) if days.any?)
      ].compact)
    end
  end

  # "From 980 on 2026-08-21 to 412 on 2026-11-19, highest 1,020 on 2026-09-02. ... 3 days have no total; ..." for the
  # main series, then each other series' latest value, the days with no total, and the days marked.
  def burndown_description(series, days)
    main = series.first
    first, last = days.first, days.last
    high = days.max_by { |day| [ main.value.call(day), -day.day.jd ] }
    words = [ "From #{number_with_delimiter(main.value.call(first))} on #{first.day.iso8601} to #{number_with_delimiter(main.value.call(last))} on #{last.day.iso8601}" ]
    words << ", highest #{number_with_delimiter(main.value.call(high))} on #{high.day.iso8601}" unless high.equal?(first) || high.equal?(last)
    text = "#{words.join}."
    series.drop(1).each { |s| text += " On #{last.day.iso8601}, #{number_with_delimiter(s.value.call(last))} #{s.name.downcase_first}." }
    missing = (first.day..last.day).count - days.size
    text += " #{pluralize(missing, 'day has', plural: 'days have')} no total; the line breaks there." if missing.positive?
    marked = days.count { |day| day.marks.any? }
    text += " #{pluralize(marked, 'day is', plural: 'days are')} marked where an import or a re-triage changed the buckets; the table names them." if marked.positive?
    text
  end

  def mark_words(marks) = marks.map { |mark| MARK_WORDS.fetch(mark) }.to_sentence

  # Rounds up to 1, 2, or 5 times a power of ten (at least 1), for the y axis.
  def nice_ceiling(value)
    return 1 if value <= 1

    power = 10**Math.log10(value).floor
    [ 1, 2, 5, 10 ].map { |step| step * power }.find { |candidate| candidate >= value }
  end

  # The decision due's tag and words (VT-OVERRIDES #261): suspended (with what got worse), past its last day, or ending.
  def due_tag(due, today)
    case due.why
    when "suspended" then tag.span("Suspended", class: "override-tag suspended")
    when "lapsed" then tag.span("Past its last day", class: "override-tag suspended")
    else
      days = (due.decision.expires_on - today).to_i
      tag.span(days.zero? ? "Ends today" : "Ends in #{pluralize(days, 'day')}", class: "override-tag")
    end
  end

  def due_words(due)
    d = due.decision
    recorded = "#{d.kind_name.downcase_first} recorded on #{d.created_at.utc.to_date.iso8601}"
    case due.why
    when "suspended"
      "#{recorded}; on #{d.ended_at.utc.to_date.iso8601} the evidence got worse (#{FindingDecisions.changes_words(d.ended_evidence.to_h)}). " \
        "It no longer applies, and the finding is due a new decision."
    when "lapsed" then "#{recorded}, until #{d.expires_on.iso8601}. Its last day has passed; it ends within the hour."
    else "#{recorded}, until #{d.expires_on.iso8601}: “#{d.reason}”"
    end
  end

  # A kind of decision due, as the fleet-wide list's filter names it (#329).
  def due_kind_label(kind)
    { "suspended" => "Suspended", "lapsed" => "Past their last day", "ending" => "Ending within #{pluralize(FindingDecisions::EXPIRING_WITHIN, 'day')}" }.fetch(kind)
  end

  # The link to decide, naming its host and advisory to screen readers, since every row's reads the same (WCAG 2.4.4;
  # review of #339, S4).
  def due_link(due)
    d = due.decision
    words = ->(label) { safe_join([ label, tag.span(" for #{d.host.name}, #{d.advisory.advisory_id}", class: "visually-hidden") ]) }
    if due.why == "suspended"
      link_to(words.("Record a new decision…"), new_vulnerability_decision_host_path(d.host, advisory_id: d.advisory_id))
    else
      link_to(words.(due.why == "lapsed" ? "See the decision" : "Change or end"), vulnerability_decision_host_path(d.host, d))
    end
  end

  private

  def chart_x(day, first_day, last_day)
    span = [ (last_day - first_day).to_i, 1 ].max
    (CHART[:left] + (day - first_day).to_i * (CHART[:right] - CHART[:left]).fdiv(span)).round(1)
  end

  def chart_y(value, max) = (CHART[:bottom] - value * (CHART[:bottom] - CHART[:top]).fdiv(max)).round(1)

  def burndown_svg(id:, title:, series:, by_day:, first_day:, last_day:)
    days = by_day.values
    max = nice_ceiling(series.map { |s| days.map { |day| s.value.call(day) }.max }.max)
    parts = [ tag.title(title, id: "#{id}_t"), tag.desc(burndown_description(series, days), id: "#{id}_d") ]
    [ 0, max / 2.0, max ].uniq.each do |tick|
      y = chart_y(tick, max)
      parts << tag.line(class: "grid", x1: CHART[:left], y1: y, x2: CHART[:right], y2: y)
      parts << tag.text(number_with_delimiter(tick == tick.floor ? tick.to_i : tick), class: "axis", x: 4, y: y + 4)
    end
    [ first_day, first_day + ((last_day - first_day) / 2), last_day ].uniq.each_with_index do |day, i|
      parts << tag.text(day.strftime("%b %-d"), class: "axis", x: chart_x(day, first_day, last_day) - (i.zero? ? 0 : 20), y: CHART[:height] - 8)
    end
    days.select { |day| day.marks.any? }.each do |day|
      x = chart_x(day.day, first_day, last_day)
      parts << tag.line(class: "event", x1: x, y1: CHART[:bottom], x2: x, y2: CHART[:bottom] - 10)
    end
    series.each do |s|
      runs(by_day, first_day, last_day).each do |run|
        points = run.map { |day| "#{chart_x(day.day, first_day, last_day)},#{chart_y(s.value.call(day), max)}" }
        parts << (points.one? ? tag.circle(class: s.css, cx: points.first.split(",").first, cy: points.first.split(",").last, r: 3) : tag.polyline(class: s.css, points: points.join(" ")))
      end
    end
    last = days.last
    parts << tag.text(number_with_delimiter(series.first.value.call(last)), class: "mark", x: CHART[:right] - 44, y: chart_y(series.first.value.call(last), max) - 6)
    tag.svg(safe_join(parts), class: "burndown", viewBox: "0 0 #{CHART[:width]} #{CHART[:height]}", role: "img", "aria-labelledby": "#{id}_t #{id}_d")
  end

  # The daily totals in runs of consecutive days (a missing day breaks the line).
  def runs(by_day, first_day, last_day)
    (first_day..last_day).slice_when { |a, b| by_day.key?(a) != by_day.key?(b) }.select { |dates| by_day.key?(dates.first) }
                         .map { |dates| dates.map { |date| by_day.fetch(date) } }
  end

  def burndown_table(id:, title:, series:, by_day:, last_day:)
    start = by_day.keys.min
    rows = (start..last_day).map do |date|
      day = by_day[date]
      cells = series.map { |s| tag.td(day ? number_with_delimiter(s.value.call(day)) : "", class: "num") }
      note = if day then day.marks.any? ? "Changed by #{mark_words(day.marks)}" : ""
      elsif date == Date.current - 1 then "Not written yet: the daily job writes it in the first hour after midnight UTC"
      else "No total recorded: the daily job did not run; runs that changed the buckets then are marked on the next day's row"
      end
      tag.tr(safe_join([ tag.td(date.iso8601), *cells, tag.td(note) ]))
    end
    head = tag.tr(safe_join([ tag.th("Day", scope: "col"), *series.map { |s| tag.th(s.name, scope: "col", class: "num") }, tag.th("Note", scope: "col") ]))
    tag.details(safe_join([ tag.summary("Show the numbers"),
                            tag.div(tag.table(safe_join([ tag.caption("#{title}, every day", class: "visually-hidden"), tag.thead(head), tag.tbody(safe_join(rows)) ])), class: "table-wrap") ]),
                id: "#{id}_numbers")
  end
end
