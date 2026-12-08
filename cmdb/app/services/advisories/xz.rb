require "fiddle"
require "fiddle/import"

module Advisories
  # A minimal binding to the system's liblzma (xz-utils' liblzma.so.5), through Fiddle, for the bounded tar.xz reader
  # (UB-S06a, ADR 0036 section 4): the stream decoder only, three functions. Chosen over the ruby-xz gem (1.0.3, last
  # released 2022-03), whose StreamReader raised LZMA_BUF_ERROR 627 MB into Canonical's archive of 2026-12-08: it calls
  # lzma_code again with no input and a full output buffer. No native extension: the server image needs only the
  # runtime library (liblzma5), which Debian's base image already has, and the fiddle gem (Ruby's own) in the Gemfile.
  #
  # Decoder.new(io).read(n) returns at most n decompressed bytes, or nil at the end of the stream. Each lzma_code call
  # writes at most CHUNK bytes, so memory is bounded by n plus CHUNK however well the input compresses (a decompression
  # bomb), and the decoder's own memory by MEMORY_LIMIT (xz's dictionary; xz -9 needs 65 MiB). Concatenated streams are
  # read as one, as xz -dc does. A truncated or corrupt stream raises Corrupt.
  module Xz
    class Corrupt < StandardError; end

    CHUNK = 64.kilobytes
    MEMORY_LIMIT = 256.megabytes
    OK = 0
    STREAM_END = 1
    RUN = 0
    FINISH = 3
    CONCATENATED = 0x08
    ERRORS = { 5 => "needs more memory than liblzma could allocate", 6 => "needs more memory than the 256 MiB decoder limit",
               7 => "is not in the xz format", 8 => "uses unsupported xz options", 9 => "is corrupt", 10 => "is truncated" }.freeze

    # liblzma's C interface (lzma/base.h, lzma/container.h); its lzma_stream is laid out the same on every 64-bit build.
    module Lib
      extend Fiddle::Importer

      dlload "liblzma.so.5"
      Stream = struct([ "void* next_in", "size_t avail_in", "uint64_t total_in", "void* next_out", "size_t avail_out", "uint64_t total_out",
                        "void* allocator", "void* internal", "void* reserved_ptr1", "void* reserved_ptr2", "void* reserved_ptr3",
                        "void* reserved_ptr4", "uint64_t seek_pos", "uint64_t reserved_int2", "size_t reserved_int3",
                        "size_t reserved_int4", "int reserved_enum1", "int reserved_enum2" ])
      extern "int lzma_stream_decoder(void*, uint64_t, uint32_t)"
      extern "int lzma_code(void*, int)"
      extern "void lzma_end(void*)"
      extern "const char* lzma_version_string()"
    end

    module_function

    # The library's version, for advisories:status and the image's smoke check.
    def version = Lib.lzma_version_string.to_s

    # Decompresses an IO of xz data. Call close when done (read_all and Advisories::TarXzReader do).
    class Decoder
      def initialize(io)
        @io = io
        @stream = Lib::Stream.malloc(Fiddle::RUBY_FREE)
        Fiddle::Pointer.new(@stream.to_ptr.to_i)[0, Lib::Stream.size] = "\0" * Lib::Stream.size # LZMA_STREAM_INIT
        @in = Fiddle::Pointer.malloc(CHUNK, Fiddle::RUBY_FREE)
        @out = Fiddle::Pointer.malloc(CHUNK, Fiddle::RUBY_FREE)
        @buffer = String.new(encoding: Encoding::BINARY)
        @finished = false
        check(Lib.lzma_stream_decoder(@stream, MEMORY_LIMIT, CONCATENATED))
        @open = true
      end

      # At most length bytes, or nil once the stream has ended and every byte was returned.
      def read(length)
        fill(length)
        return nil if @buffer.empty? && @finished

        @buffer.slice!(0, length)
      end

      def close
        Lib.lzma_end(@stream) if @open
        @open = false
      end

      private

      def fill(length)
        while @buffer.bytesize < length && !@finished
          if @stream.avail_in.zero? && !@eof
            chunk = @io.read(CHUNK)
            if chunk.nil? || chunk.empty?
              @eof = true
            else
              @in[0, chunk.bytesize] = chunk
              @stream.next_in = @in
              @stream.avail_in = chunk.bytesize
            end
          end
          code(@eof && @stream.avail_in.zero? ? FINISH : RUN)
        end
      end

      def code(action)
        @stream.next_out = @out
        @stream.avail_out = CHUNK
        result = Lib.lzma_code(@stream, action)
        produced = CHUNK - @stream.avail_out
        @buffer << @out[0, produced] if produced.positive?
        if result == STREAM_END then @finished = true
        elsif result != OK then check(result)
        elsif action == FINISH && produced.zero? then raise Corrupt, ERRORS.fetch(10) # liblzma would answer BUF_ERROR next
        end
      end

      def check(result)
        raise Corrupt, ERRORS.fetch(result, "could not be decompressed (liblzma error #{result})") unless result == OK
      end
    end
  end
end
