# For specs that force the order in which two connections take their locks.
module LockWaits
  WAITS = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')".freeze

  # Returns once another connection to this database waits for a lock.
  def wait_for_lock_wait
    connection = ActiveRecord::Base.connection
    deadline = 10.seconds.from_now
    ActiveRecord::Base.uncached do
      loop do
        connection.execute("SELECT pg_stat_clear_snapshot()") # a transaction otherwise sees the activity of its first look
        break if connection.select_value(WAITS)
        raise "no connection came to wait for a lock" if Time.current > deadline

        sleep 0.01
      end
    end
  end
end

RSpec.configure { |config| config.include LockWaits }
