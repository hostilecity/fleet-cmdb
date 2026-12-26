# A job that HostJobRequest records (#529). The job's own data says so, through every retry, so that a failed one whose
# request is gone is known to have had its work done (HostJobSweepJob#clear_done). A job queued without a request, such as
# one from an older version, never says so.
module HostRequested
  extend ActiveSupport::Concern

  KEY = "host_request".freeze

  attr_accessor :requested

  def serialize = requested ? super.merge(KEY => true) : super

  def deserialize(job_data)
    super
    self.requested = job_data[KEY]
  end
end
