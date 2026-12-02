# A package set holding a chunk whose verdicts changed after an import's run's bound (#273, EvaluationRun::Advisories),
# found once as the run splits: the run's batches find their hosts by probing these rows. Deleted with its run.
class AdvisoryRunSet < ApplicationRecord
  self.primary_key = %i[evaluation_run_id package_set_id]
end
