# Caps the error events one kind of error sends to Sentry: at most LIMIT per WINDOW seconds per process, keyed
# by the error's class and the first frame in the app (or by the message, for a message event). Every app shares
# one Sentry account and its monthly quota, so a single noisy error must not use it up (ADR 0035). The log keeps
# every error; only the copies sent to Sentry are capped.
class ErrorReportLimit
  LIMIT = 10
  WINDOW = 3600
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
        started, count = @windows[key]
        if started.nil? || now - started >= WINDOW
          @windows.delete_if { |_, (start, _)| now - start >= WINDOW } if @windows.size >= MAX_KEYS
          @windows[key] = [ now, 1 ]
          true
        elsif count < LIMIT
          @windows[key] = [ started, count + 1 ]
          true
        else
          false
        end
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
