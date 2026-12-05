module Audit
  # Every audit action name, in one place (FR-S.3).
  module Actions
    HOST_CREATED = "host.created"
    HOST_EDITED = "host.edited"
    HOST_ENROLLED = "host.enrolled"
    HOST_CREDENTIAL_REVOKED = "host.credential_revoked"
    HOST_REENROLLMENT_STARTED = "host.reenrollment_started"
    HOST_RETIRED = "host.retired"
    HOST_ENROLLMENT_TOKEN_ISSUED = "host.enrollment_token_issued"
    HOST_FIRST_INVENTORY = "host.first_inventory"
    HOST_MACHINE_ID_MISMATCH = "host.machine_id_mismatch"
    HOST_REPORT_REQUESTED = "host.report_requested"
    ONBOARDING_APPROVED = "onboarding.approved"
    ONBOARDING_REJECTED = "onboarding.rejected"
    OPERATOR_ALLOWED = "operator.allowed"
    OPERATOR_DISALLOWED = "operator.disallowed"
    OPERATOR_SIGNED_IN = "operator.signed_in"
    RELEASE_IMPORTED = "release.imported"
    RELEASE_IMPORT_REFUSED = "release.import_refused"
    RELEASE_IMPORT_FAILED = "release.import_failed"
    ROLLOUT_STARTED = "rollout.started"
    ROLLOUT_ADVANCED = "rollout.advanced"
    ROLLOUT_HALTED = "rollout.halted"
    ROLLOUT_RESUMED = "rollout.resumed"
    ROLLOUT_CANCELLED = "rollout.cancelled"
    ROLLOUT_COMPLETED = "rollout.completed"
    UPDATE_REQUESTED = "update.requested"
    UPDATE_SUCCEEDED = "update.succeeded"
    UPDATE_FAILED = "update.failed"
    UPDATE_ROLLED_BACK = "update.rolled_back"
    UPDATE_UNCONFIRMED = "update.unconfirmed"
    # #251: a host in a rollout whose agent restarted more than the restart-loop limit after the update.
    UPDATE_RESTART_LOOP = "update.restart_loop"
    SETTING_CHANGED = "setting.changed"
    RULE_CREATED = "rule.created"
    RULE_EDITED = "rule.edited"
    RULE_ENABLED = "rule.enabled"
    RULE_DISABLED = "rule.disabled"
    ADVISORY_IMPORTED = "advisory.imported"
    ADVISORY_IMPORT_FAILED = "advisory.import_failed"
    ADVISORY_IMPORT_HELD_BACK = "advisory.import_held_back"
    ADVISORY_REFRESH_REQUESTED = "advisory.refresh_requested"
    ADVISORY_REFRESH_REFUSED = "advisory.refresh_refused"
    ADVISORY_UPLOADED = "advisory.uploaded"
    ADVISORY_WITHDRAWALS_CONFIRMED = "advisory.withdrawals_confirmed"
    ADVISORY_TRIAGE_IMPORTED = "advisory.triage_imported"
    ADVISORY_TRIAGE_IMPORT_FAILED = "advisory.triage_import_failed"
    ADVISORY_TRIAGE_IMPORT_HELD_BACK = "advisory.triage_import_held_back"
    # Exploitation signals (VT-SIGNALS, #257, ADR 0032): CISA KEV and FIRST EPSS imports, and clearing the KEV data.
    SIGNAL_KEV_IMPORTED = "signal.kev_imported"
    SIGNAL_KEV_IMPORT_FAILED = "signal.kev_import_failed"
    SIGNAL_KEV_IMPORT_HELD_BACK = "signal.kev_import_held_back"
    SIGNAL_KEV_CLEARED = "signal.kev_cleared"
    SIGNAL_EPSS_IMPORTED = "signal.epss_imported"
    SIGNAL_EPSS_IMPORT_FAILED = "signal.epss_import_failed"
    SIGNAL_EPSS_IMPORT_HELD_BACK = "signal.epss_import_held_back"
    SIGNAL_EPSS_CLEARED = "signal.epss_cleared"
    # Tasks (FR-3.4, P3-S02, P3-S07): a batch and its tasks created, then one entry per state transition.
    TASK_BATCH_CREATED = "task.batch_created"
    TASK_CREATED = "task.created"
    TASK_CLAIMED = "task.claimed"
    TASK_REQUEUED = "task.requeued"
    TASK_STARTED = "task.started"
    TASK_SUCCEEDED = "task.succeeded"
    TASK_FAILED = "task.failed"
    TASK_TIMED_OUT = "task.timed_out"
    TASK_CANCELLED = "task.cancelled"
    TASK_REFUSED = "task.refused"
    TASK_EXPIRED = "task.expired"
    # Task results (P3-S04): a result that arrived after the server had ended the task, kept as an annotation, and a
    # result refused because it differs from the one already recorded or the task's state cannot take it.
    TASK_LATE_RESULT = "task.late_result"
    TASK_RESULT_CONFLICT = "task.result_conflict"
    # Task controls (P3-S05, P3-S07): an operator's request to cancel a running task, recorded beside its real state.
    TASK_CANCEL_REQUESTED = "task.cancel_requested"
    # Create-task flow (P3-S08, #32, mockup audit.html): a dashboard request to create a batch that was refused, with
    # why. Nothing was created, so the entry has no target.
    TASK_CREATION_REFUSED = "task.creation_refused"
    # Task settings (P3-S06, mockup audit.html): the restart allowlist and the task limits, with before and after.
    TASK_SETTING_SERVICE_ADDED = "task_setting.service_added"
    TASK_SETTING_SERVICE_REMOVED = "task_setting.service_removed"
    TASK_SETTING_LIMITS_CHANGED = "task_setting.limits_changed"
    # Second factor (P3-S09, mockup audit.html): setting up and replacing it, every step-up attempt, and the console reset.
    SECOND_FACTOR_ENROLLED = "second_factor.enrolled"
    SECOND_FACTOR_REPLACED = "second_factor.replaced"
    SECOND_FACTOR_RECOVERY_CODES_REPLACED = "second_factor.recovery_codes_replaced"
    SECOND_FACTOR_STEP_UP_PASSED = "second_factor.step_up_passed"
    SECOND_FACTOR_STEP_UP_FAILED = "second_factor.step_up_failed"
    SECOND_FACTOR_LOCKED = "second_factor.locked"
    SECOND_FACTOR_RECOVERY_CODE_USED = "second_factor.recovery_code_used"
    SECOND_FACTOR_RESET = "second_factor.reset"

    # Finding decisions (VT-OVERRIDES #261, VT-S06): recorded, changed, and ended by an operator; ended by the system
    # when a fix appeared or every finding resolved; expired and suspended by the system, with the evidence that changed.
    VULNERABILITY_DECISION_RECORDED = "vulnerability.decision_recorded"
    VULNERABILITY_DECISION_CHANGED = "vulnerability.decision_changed"
    VULNERABILITY_DECISION_ENDED = "vulnerability.decision_ended"
    VULNERABILITY_DECISION_EXPIRED = "vulnerability.decision_expired"
    VULNERABILITY_DECISION_SUSPENDED = "vulnerability.decision_suspended"

    # Service credentials for the operator API (OP-CREDS #346, ADR 0033): created, revoked, and replaced, in the dashboard
    # (after the second factor, by the operator) or with the rake tasks (by the system).
    SERVICE_CREDENTIAL_CREATED = "service_credential.created"
    SERVICE_CREDENTIAL_REVOKED = "service_credential.revoked"
    SERVICE_CREDENTIAL_REPLACED = "service_credential.replaced"
    # An operator API pre-registration refused because a host in the fleet has the hostname (409 host_exists) or the
    # credential is at its cap of never-enrolled pending hosts (409 too_many_pending_hosts), so probing hostnames leaves
    # a trace (owner, 2026-12-05, OP-HOSTS #347). Written after the refused request's transaction rolled back.
    SERVICE_CREDENTIAL_PREREGISTRATION_REFUSED = "service_credential.preregistration_refused"

    ALL = constants.map { |name| const_get(name) }.freeze
  end
end
