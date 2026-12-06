# Collects every two-number advisory lock the app takes, from its source, with the lock family that takes it (#359):
# PostgreSQL's pg_*advisory*lock(int, int) form, whose first number is the namespace, and SessionLock.hold's keys.
# One-number locks (hashtext of a name, or a bigint constant such as Liveness' or Partitions') are a keyspace of their
# own, apart from every two-number lock, and are left out.
#
# A family is the constant that names the namespace, wherever it is used: VulnerabilityTriage::Base takes chunk locks
# through VulnerabilityMatcher::Chunks::LOCK_NAMESPACE, so it is that family. A literal namespace is a family of its
# own, named by its file and line. A lock whose key the scan cannot read is reported, so a new form is noticed rather
# than skipped.
module AdvisoryLockNamespaces
  SOURCES = "{app,lib,db,config}/**/*.{rb,rake,sql}".freeze
  SQL_CALL = /pg_(?:try_)?advisory_(?:xact_)?(?:un)?lock(?:_shared)?\(/
  SESSION_CALL = /SessionLock\.hold\(/
  CONSTANT = /(?:::)?[A-Z]\w*(?:::[A-Z]\w*)*/
  # SessionLock's own statements take the key its callers pass, which the scan reads at SessionLock.hold.
  PASS_THROUGH = %w[app/models/session_lock.rb].freeze

  Lock = Data.define(:namespace, :family, :at)
  Unreadable = Data.define(:at, :call)

  # The locks of the app's source files: [locks, unreadable].
  def self.app
    sources = Rails.root.glob(SOURCES).sort.to_h { |path| [ path.relative_path_from(Rails.root).to_s, path.read ] }
    scan(sources)
  end

  # sources: { "relative/path.rb" => text }. Returns [locks, unreadable].
  def self.scan(sources)
    locks = []
    unreadable = []
    sources.each do |path, text|
      scope = scope_of(path)
      code = text.gsub(/^\s*#(?!\{).*$/) { |comment| " " * comment.size } # comments, kept the same length for the lines
      each_call(code, SQL_CALL) do |argument, offset|
        at = "#{path}:#{code[0, offset].count("\n") + 1}"
        result = sql_lock(argument, scope, at)
        next if result == :one_number || (result == :unknown && PASS_THROUGH.include?(path))

        result == :unknown ? unreadable << Unreadable.new(at:, call: argument) : locks << result
      end
      each_call(code, SESSION_CALL) do |argument, offset|
        at = "#{path}:#{code[0, offset].count("\n") + 1}"
        result = session_lock(argument.sub(/,\s*&\w*\s*\z/, "").strip, scope, at)
        next if result == :one_number

        result == :unknown ? unreadable << Unreadable.new(at:, call: "SessionLock.hold(#{argument})") : locks << result
      end
    end
    [ locks, unreadable ]
  end

  # { namespace => [families] } for the namespaces taken by more than one family.
  def self.shared(locks) = locks.group_by(&:namespace).transform_values { |all| all.map(&:family).uniq.sort }.select { |_, families| families.size > 1 }

  # The argument of every call of pattern in code, to its closing parenthesis, with the call's offset.
  def self.each_call(code, pattern)
    code.to_enum(:scan, pattern).each do
      start = Regexp.last_match.end(0)
      finish = closing(code, start)
      yield code[start...finish], Regexp.last_match.begin(0) if finish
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

  # A pg_*advisory*lock call's lock: a Lock, :one_number, or :unknown.
  def self.sql_lock(argument, scope, at)
    parts = split(argument)
    first = parts.first
    expression = first[/\A\#\{(.*)\}\z/m, 1]
    if parts.size == 2
      return Lock.new(namespace: Integer(first), family: "literal at #{at}", at:) if first.match?(/\A\d+\z/)

      value, name = expression && evaluate(expression, scope)
      return value.is_a?(Integer) ? Lock.new(namespace: value, family: name, at:) : :unknown
    end
    return :unknown if parts.size != 1
    return :one_number unless expression # hashtext(...), a literal number

    value, name = evaluate(expression, scope)
    return :unknown if name.nil?

    two_number(value, name, at) || (value.to_s.match?(/\A-?\d+\z/) ? :one_number : :unknown)
  end

  # A SessionLock.hold argument's lock: a Lock, :one_number, or :unknown.
  def self.session_lock(argument, scope, at)
    if (literal = argument[/\A["']([^"']*)["']\z/, 1])
      return two_number(literal, "literal at #{at}", at) || :one_number
    end
    if (format, rest = argument.match(/\A(?:\w+\.)?sanitize_sql_array\(\[\s*["']([^"']*)["']\s*,(.*)\]\)\z/m)&.captures)
      return :one_number if split(format).size == 1
      return :unknown if split(format).size != 2

      first = split(rest).first
      return Lock.new(namespace: Integer(first), family: "literal at #{at}", at:) if first.match?(/\A\d+\z/)

      value, name = evaluate(first, scope)
      return value.is_a?(Integer) ? Lock.new(namespace: value, family: name, at:) : :unknown
    end
    value, name = evaluate(argument, scope)
    return :unknown if name.nil?

    two_number(value, name, at) || (value.to_s.match?(/\A-?\d+\z/) ? :one_number : :unknown)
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
    Rails.autoloaders.main.cpath_expected_at(Rails.root.join(path).to_s)
  rescue Zeitwerk::Error, NameError
    nil
  end
end
