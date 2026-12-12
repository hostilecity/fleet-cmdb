# The per-rule fleet counts (UB-CIS-COUNTS #415) are kept by triggers. Specs outside the test transaction delete their
# hosts and results with triggers off (hosts cannot be deleted), which would leave those hosts counted in later specs'
# rules lists. So the counts are built again from what is left before the suite and after every such spec.
RSpec.configure do |config|
  config.before { CisRuleCounts.instance_variable_set(:@drift_reported_at, nil) } # the drift report's rate limit, per example
  config.before(:suite) { CisRuleCounts.rebuild! }
  config.after { |example| CisRuleCounts.rebuild! unless example.example_group.use_transactional_tests }
end
