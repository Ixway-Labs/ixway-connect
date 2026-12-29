defmodule IxwayWorker.Control.Runtime.Host do
  @moduledoc """
  Independent local authority supplied by an approved worker release.

  All callbacks must be bounded local reads. Never query the controller,
  network or database in an authorization callback. Loss, expiry, ambiguity
  or a missing observation deny permission. The control pipe requests an
  action but cannot supply approval, provisioning or execution evidence.
  """

  @type refusal :: {:error, atom()}
  @type action :: :preview | :apply | :load | :bind | :resume | :sample

  @doc """
  Return the complete, independently provisioned Controller.start/1 options.
  The channel's current? callback checks the exact committed receipt, including
  generations and device boot. The current callback checks the full active
  deployment, policy, evidence, inventory and owner epoch. Consent, assignment
  authority, availability, custody and checkpoint verification are separate.
  """
  @callback provision() :: {:ok, keyword()} | refusal()

  @doc """
  Approve this exact receipt, action and locally observed context only.

  Preview supplies pinned local runtime options. Apply supplies plan_sha256
  and all approvals. Load supplies plan_sha256. Bind supplies plan_sha256,
  inventory_sha256, owner_epoch and the reviewed serving identity. Sample
  supplies a fresh availability report. Resume supplies a mode and report.
  Each decision must already exist independently of this request.
  """
  @callback review(receipt :: map(), action(), context :: map()) ::
              {:ok, keyword() | map()} | refusal()

  @doc """
  Require independently verified custody of this single engine, bound to
  the exact physical owner, engine boot, inventory and acknowledged journal
  checkpoint. A socket, PID, response or model name cannot prove custody.
  """
  @callback custody?(
              receipt :: map(),
              identity :: map(),
              owner_epoch :: pos_integer(),
              inventory_sha256 :: String.t(),
              IxwayWorker.Journal.checkpoint()
            ) :: boolean()
end
