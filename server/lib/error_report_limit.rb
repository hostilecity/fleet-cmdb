# Caps the error events one kind of error sends to Sentry: at most LIMIT an hour and DAILY_LIMIT a day per process,
# keyed by the error's class and the first frame in the app (or by the message, for a message event). Every app shares
# one Sentry account and its monthly quota, so a single noisy error must not use it up (ADR 0035). The log keeps
# every error; only the copies sent to Sentry are capped.
class ErrorReportLimit
  LIMIT = 10
  WINDOW = 3600
  # A day's ceiling as well: 10 an hour alone would let one error in one process send about 7,200 a month, more than
  # the 5,000 the free plan allows every app together.
  DAILY_LIMIT = 30
  DAY = 86_400
  MAX_KEYS = 1_000 # past this, finished windows are dropped so the table can't grow without end

  @mutex = Mutex.new
  @windows = {}

  class << self
    # Sentry's before_send: the event, or nil to drop it.
    def filter(event, hint)
      allow?(key_for(event, hint)) ? event : nil
    end

    def allow?(key, now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
      @mutex.synchronize do
        @windows.delete_if { |_, windows| now - windows[2] >= DAY } if @windows.size >= MAX_KEYS
        hour, count, day, daily = @windows[key]
        hour, count = now, 0 if hour.nil? || now - hour >= WINDOW
        day, daily = now, 0 if day.nil? || now - day >= DAY
        allowed = count < LIMIT && daily < DAILY_LIMIT
        @windows[key] = allowed ? [ hour, count + 1, day, daily + 1 ] : [ hour, count, day, daily ]
        allowed
      end
    end

    def reset!
      @mutex.synchronize { @windows.clear }
    end

    def key_for(event, hint)
      error = hint.is_a?(Hash) ? hint[:exception] : nil
      return "message:#{event.respond_to?(:message) ? event.message : event}" unless error

      root = Rails.root.to_s
      frame = Array(error.backtrace).find { |line| line.start_with?(root) && !line.include?("/vendor/") }
      "#{error.class.name}@#{frame&.sub(/:in .*\z/, "")}"
    end
  end
end
