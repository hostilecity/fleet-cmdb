# A re-enrollment writes no CIS history (#430, owner 2026-12-22): the results become not evaluated, and only a check whose
# next result differs from the last recorded one gets an entry. That one is kept beside the result it was replaced by, not
# read from the history, which retention prunes ("none" when nothing was recorded, "disabled" when the rule
# was). The entry says it follows a
# re-enrollment, since nothing else in it or before it does.
#
# No row is rewritten: a nullable column, and a constant default. Each ALTER takes its ACCESS EXCLUSIVE lock for a moment
# (the second on every partition too) and gives up after 3 s.
class KeepCisResultsThroughAReenrollment < ActiveRecord::Migration[8.1]
  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :cis_results, :before_reenrollment, :string, limit: 16
    add_column :cis_result_changes, :after_reenrollment, :boolean, null: false, default: false
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_column :cis_result_changes, :after_reenrollment
    remove_column :cis_results, :before_reenrollment
  end
end
