defmodule IxwayWorker.Control.Runtime.Source do
  @moduledoc """
  Independent local observations supplied by a reviewed worker build.

  Pin profile/0 for one physical owner for the life of the controller.
  The engine paths and channel must be locally provisioned. A profile is
  never an approval. Serve read/1 from protected, independently committed
  records. Preserve the original observation times on both local clocks.
  Missing, stale, changed or disputed facts must give a negative result.

  Each record has a separate purpose. In particular, assignment permission
  comes from a reviewed project grant for that exact assignment digest.
  A physical outcome must come from independent engine evidence. A parent
  request, HTTP reply, socket, PID or self-reported status cannot supply it.

  Return the independent checkpoint and custody observations together
  from one atomic read of the protected store in witness/0. Never derive
  one from the other. Each keeps its own original clocks and lifetime.
  A checkpoint may exist before custody does. Return custody: nil then.
  A missing, partial or stale custody proof cannot authorize any work.

  Keep these bounded callbacks local. Never call into the controller,
  journal, a database or the network. Only publish/2 may mutate anything.
  It must fence the predecessor and durably commit exactly the proposed
  successor before returning its acknowledgement. Keep that witness
  independent of the journal itself.
  """

  alias IxwayWorker.Journal
  @type failure :: {:error, atom()}
  @type profile :: %{
          channel: keyword(),
          journal_dir: String.t(),
          owner_sha256: String.t(),
          runtime: %{
            stage: String.t(),
            directory: String.t(),
            helper: String.t(),
            helper_sha256: String.t(),
            port: pos_integer()
          }
        }
  @type key ::
          :owner
          | :session
          | :plan
          | :approval
          | :capacity
          | :deployment
          | :activation
          | :drain
          | {:task, String.t()}
          | {:physical, String.t()}
  @type observation :: %{
          profile_sha256: String.t(),
          observed_at_ms: pos_integer(),
          observed_mono_ms: integer(),
          valid_for_ms: 1..5000,
          value: map()
        }
  @type witness :: %{checkpoint: observation(), custody: observation() | nil}
  @callback witness() :: {:ok, witness()} | failure()
  @callback profile() :: {:ok, profile()} | failure()
  @callback read(key()) :: {:ok, observation()} | failure()
  @callback publish(Journal.checkpoint(), Journal.checkpoint()) ::
              {:ok, Journal.checkpoint()} | failure()
end
