require "rails_helper"

# Second factors stored in production are readable only while the keys derived for them stay the same (#500). Both are
# derived from texts that keep the project's old name, whatever the project is called (ADR 0038).
RSpec.describe "Second-factor key derivation" do
  it "derives the keys that the stored second factors were written with" do
    expect(Rails.configuration.active_record.encryption.key_derivation_salt).to eq("fleet-cmdb active record encryption")
    # The key the test environment's FLEET_ENCRYPTION_KEY gave before the rename.
    expect(Digest::SHA256.hexdigest(Rails.configuration.x.second_factor.recovery_code_key)).to eq("84ab42bee457283cea527d6c4e8eec8e3a5af6c8972f0d372cd67d573a20b9c8")
  end
end
