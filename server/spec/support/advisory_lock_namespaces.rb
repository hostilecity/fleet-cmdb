# Collects every two-number advisory lock the app takes, from its source, with the lock family that takes it (#359):
# PostgreSQL's pg_*advisory*lock(int, int) form, whose first number is the namespace, and SessionLock.hold's keys.
# One-number locks (hashtext of a name, or a bigint constant such as Liveness' or Partitions') are a keyspace of their
# own, apart from every two-number lock, and are left out.
#
# A family is the constant that names the namespace, and the lock's level, wherever it is used: VulnerabilityTriage::Base
# takes chunk locks through VulnerabilityMatcher::Chunks::LOCK_NAMESPACE at transaction level, so it is that family,
# while a session lock on the same constant would be another one. A literal namespace is a family of its own, named by
# its file and line. A lock the scan cannot read is reported, never skipped: a key it cannot work out, a
# call whose closing parenthesis it cannot find, and any other mention of an advisory lock function or of
# SessionLock.hold that is not a call it read (review of #361).
module AdvisoryLockNamespaces
  # Relative to the repository: the server's code, scripts and SQL, and the ops scripts and SQL (review of #361).
  SOURCES = [ "server/{app,lib,db,config}/**/*.{rb,rake,sql}", "server/{bin,script}/**/*", "ops/**/*.{sh,sql}" ].freeze
  # SQL is case-insensitive, and a space may come before the parenthesis.
  SQL_CALL = /\bpg_(?:try_)?advisory_(?:xact_)?(?:un)?lock(?:_shared)?\s*\(/i
  SESSION_CALL = /\bSessionLock\s*\.\s*hold\s*\(/
  # Every mention that must be a call the scan read: any word naming an advisory lock (Active Record's
  # get_advisory_lock too), and SessionLock.hold however it is called.
  MENTION = /\b\w*advisory\w*lock\w*|\bSessionLock\s*\.\s*hold\b/i
  CONSTANT = /(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*/
  DIGITS = /\A-?\d+\z/
  # SessionLock's own statements take the key its callers pass, which the scan reads at SessionLock.hold.
  PASS_THROUGH = %w[server/app/models/session_lock.rb].freeze
  # A full-line comment (Ruby, shell, or a Ruby string's #{ excepted). [ \t], not \s, so the newlines before it stay.
  COMMENT = /^[ \t]*#(?!\{).*$/

  Lock = Data.define(:namespace, :family, :at)
  Unreadable = Data.define(:at, :call)

  def self.root = Rails.root.parent

  # The locks of the repository's source files: [locks, unreadable].
  def self.app = scan(paths.to_h { |path| [ path, root.join(path).binread.force_encoding(Encoding::UTF_8).scrub ] })

  # The files scanned, from the repository.
  def self.paths = SOURCES.flat_map { |pattern| root.glob(pattern) }.select(&:file?).map { |path| path.relative_path_from(root).to_s }.uniq.sort

  # sources: { "path/from/the/repository" => text }. Returns [locks, unreadable].
  def self.scan(sources)
    locks = []
    unreadable = []
    sources.each do |path, text|
      scope = scope_of(path)
      code = strip_comments(text)
      line = ->(offset) { "#{path}:#{code[0, offset].count("\n") + 1}" }
      read = []
      each_call(code, SQL_CALL) do |argument, offset|
        read << offset
        level = code[offset, 40].match?(/\Apg_(?:try_)?advisory_xact_/i) ? "transaction" : "session"
        result = argument ? sql_lock(argument, scope, line.(offset)) : :unknown
        result = result.with(family: "#{result.family} (#{level})") if result.is_a?(Lock)
        next if result == :one_number || (result == :unknown && argument && PASS_THROUGH.include?(path))

        call = argument || "no closing parenthesis: #{code[offset, 60]}"
        result == :unknown ? unreadable << Unreadable.new(at: line.(offset), call:) : locks << result
      end
      each_call(code, SESSION_CALL) do |argument, offset|
        read << offset
        result = argument ? session_lock(argument.sub(/,\s*&\w*\s*\z/, "").strip, scope, line.(offset)) : :unknown
        result = result.with(family: "#{result.family} (session)") if result.is_a?(Lock)
        next if result == :one_number

        call = argument ? "SessionLock.hold(#{argument})" : "no closing parenthesis: #{code[offset, 60]}"
        result == :unknown ? unreadable << Unreadable.new(at: line.(offset), call:) : locks << result
      end
      code.to_enum(:scan, MENTION).map { Regexp.last_match }.reject { |match| read.include?(match.begin(0)) }.each do |match|
        unreadable << Unreadable.new(at: line.(match.begin(0)), call: "not a call the scan reads: #{match[0]}")
      end
    end
    [ locks, unreadable ]
  end

  # The text with its full-line comments blanked, each kept the same length so offsets and line numbers stay.
  def self.strip_comments(text) = text.gsub(COMMENT) { |comment| " " * comment.size }

  # { namespace => [families] } for the namespaces taken by more than one family.
  def self.shared(locks) = families(locks).select { |_, all| all.size > 1 }

  # { namespace => [families] } of every lock.
  def self.families(locks) = locks.group_by(&:namespace).transform_values { |all| all.map(&:family).uniq.sort }

  # The argument of every call of pattern in code, to its closing parenthesis (nil when it has none), with the call's
  # offset.
  def self.each_call(code, pattern)
    code.to_enum(:scan, pattern).map { Regexp.last_match }.each do |match|
      finish = closing(code, match.end(0))
      yield(finish && code[match.end(0)...finish], match.begin(0))
    end
  end

  # The index of the parenthesis that closes the one before start, skipping over #{...}, brackets and quotes.
  def self.closing(code, start)
    depth = 0
    index = start
    while index < code.size
      char = code[index]
      if code[index, 2] == "\#{"
        index = interpolation_end(code, index + 2)
        return nil unless index
      elsif "'\"".include?(char)
        index = code.index(char, index + 1) || (return nil)
      elsif "([{".include?(char)
        depth += 1
      elsif ")]}".include?(char)
        return index if depth.zero? && char == ")"

        depth -= 1
      end
      index += 1
    end
    nil
  end

  # The index of the brace that ends an interpolation whose body starts at start.
  def self.interpolation_end(code, start)
    depth = 1
    (start...code.size).each do |index|
      depth += 1 if code[index] == "{"
      depth -= 1 if code[index] == "}"
      return index if depth.zero?
    end
    nil
  end

  # The argument split at its top-level commas; each #{...}, bracketed part and quoted part stays whole.
  def self.split(argument)
    parts = [ +"" ]
    index = 0
    depth = 0
    while index < argument.size
      char = argument[index]
      if argument[index, 2] == "\#{"
        finish = interpolation_end(argument, index + 2) || argument.size - 1
        parts.last << argument[index..finish]
        index = finish + 1
        next
      elsif "'\"".include?(char)
        finish = argument.index(char, index + 1) || argument.size - 1
        parts.last << argument[index..finish]
        index = finish + 1
        next
      end
      depth += 1 if "([{".include?(char)
      depth -= 1 if ")]}".include?(char)
      if char == "," && depth.zero?
        parts << +""
      else
        parts.last << char
      end
      index += 1
    end
    parts.map(&:strip)
  end

  # The lock of a key written as SQL (a pg_*advisory*lock call's argument, or a SessionLock key string): a Lock,
  # :one_number, or :unknown. strict: a single part is one-number only when it reads as digits (a SessionLock key);
  # otherwise any single part that is not one whole interpolation is (hashtext(...) in SQL).
  def self.sql_lock(argument, scope, at, strict: false)
    parts = split(argument)
    first = parts.first
    expression = first[/\A\#\{(.*)\}\z/m, 1]
    if parts.size == 2
      return Lock.new(namespace: Integer(first), family: "literal at #{at}", at:) if first.match?(DIGITS)

      value, name = expression && evaluate(expression, scope)
      return value.is_a?(Integer) ? Lock.new(namespace: value, family: name, at:) : :unknown
    end
    return :unknown if parts.size != 1
    return first.match?(DIGITS) || !strict ? :one_number : :unknown unless expression

    value, name = evaluate(expression, scope)
    return :unknown if name.nil?

    two_number(value, name, at) || (value.to_s.match?(DIGITS) ? :one_number : :unknown)
  end

  # A SessionLock.hold argument's lock: a Lock, :one_number, or :unknown. A key is one-number only when it reads as
  # digits; a string key is read as SQL, interpolations included (review of #361).
  def self.session_lock(argument, scope, at)
    if (literal = argument[/\A"(.*)"\z/m, 1] || argument[/\A'([^'#]*)'\z/, 1])
      return sql_lock(literal, scope, at, strict: true)
    end
    if (format, rest = argument.match(/\A(?:\w+\.)?sanitize_sql_array\(\[\s*["']([^"']*)["']\s*,(.*)\]\)\z/m)&.captures)
      return :unknown if split(format).size != 2

      first = split(rest).first
      return Lock.new(namespace: Integer(first), family: "literal at #{at}", at:) if first.match?(DIGITS)

      value, name = evaluate(first, scope)
      return value.is_a?(Integer) ? Lock.new(namespace: value, family: name, at:) : :unknown
    end
    value, name = evaluate(argument, scope)
    return :unknown if name.nil?

    two_number(value, name, at) || (value.to_s.match?(DIGITS) ? :one_number : :unknown)
  end

  # A Lock when value is a two-number key ("196, 3", or [ 259, 1 ] once joined), else nil.
  def self.two_number(value, family, at)
    namespace = value.to_s[/\A\s*(-?\d+)\s*,\s*-?\d+\s*\z/, 1]
    namespace && Lock.new(namespace: Integer(namespace), family:, at:)
  end

  # [value, constant name] of CONSTANT, CONSTANT.to_s, CONSTANT.first or CONSTANT.join("..."); [nil, nil] otherwise.
  def self.evaluate(expression, scope)
    match = expression.strip.match(/\A(#{CONSTANT})(?:\.(to_s|first)|\.join\((["'])(.*?)\3\))?\z/)
    return [ nil, nil ] unless match

    value, name = constant(match[1], scope)
    return [ nil, nil ] unless name

    value = case match[2]
    when "to_s" then value.to_s
    when "first" then value.first
    else match[4] ? value.join(match[4]) : value
    end
    [ value, name ]
  end

  # [value, qualified name] of a constant named in a file of scope, looked up as Ruby would there (the lexical scopes
  # from the innermost, then the top level).
  def self.constant(name, scope)
    return [ Object.const_get(name.delete_prefix("::")), name.delete_prefix("::") ] if name.include?("::")

    parts = scope.to_s.split("::")
    parts.size.downto(0).each do |size|
      owner = size.zero? ? Object : Object.const_get(parts.first(size).join("::"))
      return [ owner.const_get(name, false), [ *parts.first(size), name ].join("::") ] if owner.const_defined?(name, false)
    end
    [ nil, nil ]
  rescue NameError
    [ nil, nil ]
  end

  # The constant a file defines, as Zeitwerk expects it (nil outside the autoloaded directories).
  def self.scope_of(path)
    Rails.autoloaders.main.cpath_expected_at(root.join(path).to_s)
  rescue Zeitwerk::Error, NameError
    nil
  end
end
