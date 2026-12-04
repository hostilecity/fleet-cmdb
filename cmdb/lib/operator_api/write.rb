module OperatorApi
  # The transaction every operator API write runs in (OP-CREDS #346, "Lock order"; OperatorApi::V1::BaseController uses
  # it for every write action). It locks the credential's row FOR SHARE and re-checks that it is neither revoked nor
  # expired before the block locks any host or takes the hostname lock. ServiceCredentials::Replace takes the same row
  # FOR UPDATE first, so a write by the old credential either commits before a replace (whose UPDATE then moves the host
  # it created or changed) or waits for it and finds the credential revoked: AgentApi::Unauthorized (401), nothing
  # written. Neither takes a host before the credential, so they cannot deadlock. The credential's last use is never
  # written in here (ServiceCredential#record_use!).
  module Write
    module_function

    # Yields the locked, still usable credential inside the transaction and returns the block's value.
    def run(credential_id, now: Time.current)
      ApplicationRecord.transaction do
        credential = ServiceCredential.lock_for_write(credential_id, now:) or raise AgentApi::Unauthorized
        yield credential
      end
    end
  end
end
