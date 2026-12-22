module Api
  module V1
    # Foundation for every /api/v1 endpoint (FR-S.2, DEC-08, P1-S06):
    #
    # - JSON bodies are read and parsed here, not through Rails params, so the size limit applies before any
    #   parsing and every failure gets the documented error envelope.
    # - An endpoint that sets accepts_gzip takes a body sent with Content-Encoding: gzip. max_body_bytes then
    #   limits the decompressed body, read only that far, so a small compressed body cannot expand without
    #   bound; the compressed body is limited by AgentApiRequestGuard. Other encodings are refused.
    # - Bodies are validated against docs/api/schemas for the body's schema_version. Unknown fields are
    #   ignored and logged by path (never by value); wrong types and out-of-range values are rejected.
    # - Agents older than the configured minimum get 426 agent_version_unsupported, except on the endpoints that
    #   keep the update path open (FR-S.5, ADR 0018): heartbeats, which deliver the agent_update directive, and
    #   update results. Those declare `self.enforces_minimum_agent_version = false`. Release downloads carry no
    #   agent version at all.
    # - Write actions run in one transaction, so a failed request leaves nothing half-written.
    # - Unexpected errors return 500 internal_error without internals.
    class BaseController < ActionController::API
      JSON_MAX_NESTING = 16
      # The most digits a number in a body may have in a row. JSON.parse makes a longer integer a Bignum, whose cost
      # grows faster than its length and holds the interpreter lock: a 4 MB number took about 0.7 s with GMP and 4 s
      # without, inside the body and rate limits. The longest number docs/api allows has 16 digits (2^53 - 1), so this
      # leaves room for any valid value, fraction and exponent digits included.
      MAX_NUMBER_DIGITS = 32
      LONG_DIGITS = /[0-9]{#{MAX_NUMBER_DIGITS + 1}}/no
      # One whole JSON string (unterminated: to the end), so digits inside strings do not count. Matched on the bytes.
      JSON_STRING = /"(?:[^"\\]|\\.)*+"?/mn
      # Tells an agent its host is waiting for a new enrollment token to be redeemed (docs/api/README.md).
      ENROLLMENT_STATE_HEADER = "Fleet-Enrollment-State"

      REPORT_ID_FORMAT = /\A\h{8}-\h{4}-\h{4}-\h{4}-\h{12}\z/

      class_attribute :max_body_bytes, default: 64.kilobytes
      class_attribute :accepts_gzip, default: false
      class_attribute :enforces_minimum_agent_version, default: true

      rescue_from StandardError, with: :render_unexpected_error
      rescue_from AgentApi::Error, with: :render_api_error

      # Rails' rate_limit with the agent API's store and the documented 429 (with Retry-After). limit is a
      # { to:, within: } setting from config/initializers; by keys the counter (a credential, a client address).
      # store defaults to Rails.cache (shared by every process); the per-credential limit passes its in-memory one.
      def self.limits_rate(name, limit, by:, store: AgentApi.rate_limit_store, **options)
        rate_limit(to: limit[:to], within: limit[:within], by:, store:, name:, scope: "agent_api",
                   with: -> { rate_limited!(limit[:within]) }, **options)
      end

      # Validates the JSON body against docs/api/schemas/v<schema_version>/<name>.schema.json for the
      # given actions and exposes it as #payload.
      def self.validates_body_with(schema_name, **options)
        before_action(**options) { @payload = validated_body(schema_name) }
      end

      # Runs the given actions inside one database transaction.
      def self.atomic(*actions)
        around_action :in_transaction, only: actions
      end

      def not_found
        raise AgentApi::NotFound
      end

      private

      attr_reader :payload

      def validated_body(schema_name)
        data = parse_body
        check_agent_version!(data["agent_version"]) if enforces_minimum_agent_version
        version = AgentApi::Schema.exists?(schema_name, data["schema_version"]) ? data["schema_version"] : AgentApi::Schema.latest_version
        errors = AgentApi::Schema.errors(schema_name, version, data)
        raise AgentApi::ValidationFailed.new(details: errors) if errors.any?

        unknown = AgentApi::Schema.undeclared_pointers(schema_name, version, data)
        # Only a report id the schema declares, and so validated as a UUID, reaches the log, so a log line can be
        # matched to a report. An undeclared report_id (a heartbeat has none) is body content and stays out; the
        # format check is a second guard should a schema ever declare it more loosely.
        Current.report_id = data["report_id"] if !unknown.include?("/report_id") && data["report_id"].is_a?(String) && data["report_id"].match?(REPORT_ID_FORMAT)
        # Field names come from the agent too, so control characters are removed before logging them.
        logger.info("[agent_api] ignored unknown fields #{unknown.join(' ').gsub(/[[:cntrl:]]/, '').truncate(1_000)}") if unknown.any?
        data
      end

      def parse_body
        unless request.media_type == "application/json"
          raise AgentApi::ValidationFailed.new("The request body must be JSON (Content-Type: application/json).")
        end

        body = read_body
        raise AgentApi::ValidationFailed.new("The request body has a number longer than #{MAX_NUMBER_DIGITS} digits.") if long_number?(body)

        data = JSON.parse(body, max_nesting: JSON_MAX_NESTING)
        raise AgentApi::ValidationFailed.new("The request body must be a JSON object.") unless data.is_a?(Hash)

        data
      rescue JSON::ParserError, JSON::NestingError, EncodingError
        raise AgentApi::ValidationFailed.new("The request body is not valid JSON.")
      end

      # Whether the body has more than MAX_NUMBER_DIGITS digits in a row outside its strings, checked before parsing.
      # Read as bytes, so the scan itself never fails on invalid UTF-8: the body then goes to JSON.parse and the endpoint
      # unchanged, and each handles encoding as before (task output keeps invalid UTF-8 and scrubs it, docs/api/README.md).
      # A body that is not JSON gets some answer here and is refused by JSON.parse.
      def long_number?(body)
        bytes = body.b
        # The usual case, and fast (a few ms for 4 MB): no such run anywhere, strings included.
        return false unless bytes.tr("0-9", "0").include?("0" * (MAX_NUMBER_DIGITS + 1))

        # One linear pass: skip to the next quote or digit, then over one whole string or one run of digits.
        scanner = StringScanner.new(bytes)
        until scanner.eos?
          scanner.skip(/[^"0-9]+/n)
          next if scanner.skip(JSON_STRING)
          return true if scanner.skip(LONG_DIGITS)

          scanner.skip(/[0-9]+/n)
        end
        false
      end

      # Reads at most max_body_bytes, whether or not Content-Length is sent, decompressing a gzip body first
      # where the endpoint accepts one.
      def read_body
        body =
          case request.headers["Content-Encoding"].to_s.strip.downcase
          when "", "identity" then read_plain_body
          when "gzip" then accepts_gzip ? read_gzip_body : unsupported_encoding!
          else unsupported_encoding!
          end
        body.force_encoding(Encoding::UTF_8)
      end

      def read_plain_body
        raise AgentApi::PayloadTooLarge if request.content_length.to_i > max_body_bytes

        body = request.body.read(max_body_bytes + 1).to_s
        raise AgentApi::PayloadTooLarge if body.bytesize > max_body_bytes

        body
      end

      # GzipReader#read(n) stops after n decompressed bytes; reading to the end checks the length and CRC.
      def read_gzip_body
        reader = Zlib::GzipReader.new(request.body)
        body = reader.read(max_body_bytes + 1).to_s
        raise AgentApi::PayloadTooLarge if body.bytesize > max_body_bytes

        reader.finish
        body
      rescue Zlib::Error
        raise AgentApi::ValidationFailed.new("The request body is not valid gzip.")
      end

      def unsupported_encoding!
        raise AgentApi::ValidationFailed.new("The request body's Content-Encoding is not supported#{' (use gzip or none)' if accepts_gzip}.")
      end

      def check_agent_version!(reported)
        version = AgentApi::AgentVersion.parse(reported) or return # an invalid version fails schema validation

        minimum = AgentApi::AgentVersion.parse(AgentApi.config.minimum_agent_version)
        raise AgentApi::AgentVersionUnsupported if version < minimum
      end

      def in_transaction(&)
        ApplicationRecord.transaction(&)
      end

      def render_api_error(error)
        response.set_header("Retry-After", @retry_after.to_s) if (error.is_a?(AgentApi::RateLimited) || error.is_a?(AgentApi::Overloaded)) && @retry_after
        response.set_header(ENROLLMENT_STATE_HEADER, "pending") if error.is_a?(AgentApi::ReenrollmentRequired)
        body = { code: error.code, message: error.message, request_id: request.request_id, details: error.details.presence }
        render json: { error: body.compact }, status: error.status
      end

      def render_unexpected_error(error)
        detail = Rails.env.production? ? "" : ": #{error.message}"
        logger.error("[agent_api] unhandled #{error.class}#{detail}\n#{Rails.backtrace_cleaner.clean(error.backtrace.to_a).first(5).join("\n")}")
        # To Sentry when it is set up (ADR 0035), tagged with the API it came through.
        Rails.error.report(error, handled: true, source: self.class.name.start_with?("OperatorApi::") ? "operator_api" : "agent_api")
        render_api_error(AgentApi::InternalError.new)
      end

      def rate_limited!(within)
        @retry_after = within.to_i
        raise AgentApi::RateLimited
      end
    end
  end
end
