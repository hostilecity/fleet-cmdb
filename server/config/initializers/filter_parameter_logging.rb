# Be sure to restart your server when you modify this file.

# Configure parameters to be partially matched (e.g. passw matches password) and filtered from the log file.
# Use this to limit dissemination of sensitive information.
# See the ActiveSupport::ParameterFilter documentation for supported notations and behaviors.
Rails.application.config.filter_parameters += [
  :passw, :email, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn, :cvv, :cvc,
  # Fleet Security: agent credentials, enrollment tokens, OAuth and session material
  :authorization, :credential, :bearer, :enroll, :api_key, :session, :code, :state, :id_token, :recovery,
  # Headers and cookies if they are ever logged as parameters, signing material, and the like (NFR-1, P1-S12)
  :cookie, :signature, :private, :passphrase
]
