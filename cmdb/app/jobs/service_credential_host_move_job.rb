# Finishes the batched move of a replaced service credential's hosts to its successor (ServiceCredentials::HostMove,
# OP-CREDS #346): enqueued by a replace whose request ran out of its time budget, and every 5 minutes with no argument
# (config/recurring.yml) to resume any move a lost job or a crash left unfinished. The successor manages those hosts
# meanwhile through its lineage, so a delay changes no authorization. Audited as the system.
class ServiceCredentialHostMoveJob < ApplicationJob
  def perform(credential_id = nil)
    targets = credential_id ? ServiceCredential.where(id: credential_id) : ServiceCredential.where.not(replaced_from_id: nil).where(host_move_finished_at: nil)
    targets.where(replaced_by_id: nil).find_each do |target|
      result = ServiceCredentials::HostMove.new(target, actor: Audit::SYSTEM).run
      logger.info("[service_credentials] moved #{result.moved} hosts to #{target.key_id}#{' (finished)' if result.finished}")
    end
  end
end
