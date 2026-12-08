# The fleet profile's tables (Ecosystems: TABLE, PROFILES, BACKPORTS, MANAGERS; DEC-01, DEC-36) are checked when the
# server starts, so a malformed profile stops the boot rather than matching hosts against the wrong data.
Rails.application.config.after_initialize { Ecosystems.check! }
