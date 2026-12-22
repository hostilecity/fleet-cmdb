module Advisories
  # xz decompression for the bounded tar.xz reader (UB-S06a, ADR 0036 section 4): the system's `xz -dc` (xz-utils, which
  # Debian's security updates patch with liblzma itself) in a child process, its stdout streamed to the reader. It
  # replaced a Fiddle binding to liblzma on the review of #423 (owner item 1, decided conservatively): a fault in the
  # decoder is then a child's non-zero exit, never memory corruption inside the job worker, and the decoder's memory
  # leaves the Ruby heap.
  #
  # - The child gets no shell, a fixed PATH and no other environment, the archive on stdin (so no file name reaches its
  #   messages), `--memlimit-decompress=256MiB`, one thread, an address-space limit and, when the import has a time
  #   limit, a CPU-time limit of the same length (setrlimit, through Process.spawn).
  # - read(n) returns at most n decompressed bytes, or nil once xz has exited and every byte was returned. At end of
  #   output it waits for xz and refuses (Corrupt) a non-zero exit, a death by signal, or anything on stderr: so the
  #   stream's integrity check, index and footer are verified, and a truncated stream, a bad check, garbage after the
  #   stream or a truncated second stream are refused. The caller counts the bytes against its own caps.
  # - close kills the child's process group unless it has exited, and always reaps it. Callers must close (TarXzReader
  #   does, in ensure), including after a cap, the time limit or a refusal. A worker killed outright (an OOM kill, or
  #   Solid Queue's exit! after its shutdown timeout) runs no ensure: xz then dies of SIGPIPE on its next write, and the
  #   container's init reaps it (ops/deploy/deploy.sh runs both containers with --init).
  module Xz
    class Corrupt < StandardError; end

    # The deadline passed while waiting for xz's output (a stalled or very slow child).
    class TimedOut < StandardError; end

    COMMAND = "xz".freeze
    ENVIRONMENT = { "PATH" => "/usr/bin:/bin", "LC_ALL" => "C" }.freeze
    MEMORY_LIMIT = 256.megabytes
    # The child's address space: the decoder's 256 MiB plus xz's own mappings and buffers.
    ADDRESS_LIMIT = 768.megabytes
    CHUNK = 64.kilobytes
    STDERR_LIMIT = 4.kilobytes
    # xz's messages (LC_ALL=C) in the reader's words; anything else is quoted, cleaned and cut short.
    MESSAGES = { "Unexpected end of input" => "is truncated", "Compressed data is corrupt" => "is corrupt",
                 "File format not recognized" => "is not in the xz format", "Memory usage limit reached" => "needs more memory than the %d MiB decoder limit",
                 "Unsupported options" => "uses unsupported xz options" }.freeze

    # Decompresses the xz file at path in a child process. cpu_seconds: the child's CPU-time limit, or nil. deadline: a
    # CLOCK_MONOTONIC time past which a read waiting for output raises TimedOut, or nil.
    class Decoder
      def initialize(path, cpu_seconds: nil, deadline: nil)
        @deadline = deadline
        @out, out_writer = IO.pipe
        @err, err_writer = IO.pipe
        limits = { rlimit_as: ADDRESS_LIMIT }
        limits[:rlimit_cpu] = Integer(cpu_seconds).clamp(1, nil) if cpu_seconds
        @pid = Process.spawn(ENVIRONMENT, COMMAND, "--decompress", "--stdout", "--threads=1", "--memlimit-decompress=#{MEMORY_LIMIT / 1.megabyte}MiB",
                             in: [ path.to_s, File::RDONLY ], out: out_writer, err: err_writer, unsetenv_others: true, pgroup: true, close_others: true, **limits)
        @out.binmode
        @stderr = "".b
        @stderr_reader = Thread.new { read_stderr }
      rescue SystemCallError => e
        close_pipes
        raise Corrupt, "could not be decompressed: xz could not be started (#{e.class.name.demodulize})"
      ensure
        out_writer&.close
        err_writer&.close
      end

      # At most length bytes, or nil once xz has exited cleanly and every byte was returned.
      def read(length)
        return nil if @status

        data = "".b
        while data.bytesize < length
          begin
            data << @out.read_nonblock(length - data.bytesize)
          rescue IO::WaitReadable
            wait_for_output
          rescue EOFError
            break
          end
        end
        return data unless data.empty?

        finish!
        nil
      end

      # Waits for xz and raises Corrupt unless it exited 0 with nothing on stderr. Idempotent.
      def finish!
        return if @status

        @out.close
        _, @status = Process.wait2(@pid)
        @stderr_reader.join
        reason = failure
        raise Corrupt, reason if reason
      end

      def close
        unless @status
          begin
            Process.kill("KILL", -@pid)
          rescue Errno::ESRCH
            nil # it had exited already
          end
          @out.close unless @out.closed?
          Process.wait(@pid)
          @status = $?
        end
        @stderr_reader&.join
        close_pipes
      end

      private

      # Waits until xz writes, or raises TimedOut once the deadline has passed.
      def wait_for_output
        return @out.wait_readable unless @deadline

        left = @deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise TimedOut, "xz's output did not come within the time limit" unless left.positive? && @out.wait_readable(left)
      end

      # Runs until xz's stderr closes, which close and finish! wait for (join) before closing the pipe.
      def read_stderr
        while (chunk = @err.read(1024))
          @stderr << chunk if @stderr.bytesize < STDERR_LIMIT
        end
      end

      def close_pipes = [ @out, @err ].each { |io| io.close if io && !io.closed? }

      # The reason to refuse the stream, or nil when xz succeeded.
      def failure
        message = @stderr.force_encoding(Encoding::UTF_8).scrub("?").lines.first.to_s.sub(/\Axz: \(stdin\): /, "").strip
        known = MESSAGES.find { |text, _| message.start_with?(text) }&.last&.then { |words| words.sub("%d", (MEMORY_LIMIT / 1.megabyte).to_s) }
        said = known || (message.empty? ? nil : "could not be decompressed (xz: #{Record.clean_text(message, 160)})")
        if @status.signaled? then "could not be decompressed (xz was stopped by signal #{Signal.signame(@status.termsig)})"
        elsif !@status.success? then said || "could not be decompressed (xz exited with status #{@status.exitstatus})"
        elsif !@stderr.empty? then said
        end
      end
    end
  end
end
