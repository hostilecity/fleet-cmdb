# The package sets an import's run re-matches the hosts of (#273, review of #332): those holding a chunk whose verdicts
# changed after the run's bound, found once as the run splits, one GIN probe a changed chunk, so its batches find
# their hosts by probing this table by key instead of scanning the sets' GIN index again (as triage_run_sets does for
# triage runs). Deleted with its run, and once it finishes or is superseded.
class CreateAdvisoryRunSets < ActiveRecord::Migration[8.1]
  def change
    create_table :advisory_run_sets, primary_key: %i[evaluation_run_id package_set_id] do |t|
      t.bigint :evaluation_run_id, null: false
      t.bigint :package_set_id, null: false
    end
    add_foreign_key :advisory_run_sets, :evaluation_runs, on_delete: :cascade
  end
end
