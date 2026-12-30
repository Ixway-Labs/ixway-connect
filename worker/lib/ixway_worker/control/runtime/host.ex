defmodule IxwayWorker.Control.Runtime.Host do
  @moduledoc """
  Independent local authority supplied by an approved worker release.

  All callbacks must be bounded local reads. Never query the controller,
  network or database in an authorization callback. Loss, expiry, ambiguity
  or a missing observation deny permission. The control pipe requests an
  action but cannot supply approval, provisioning or execution evidence.
  """

  alias IxwayWorker.Attachment.Recipe
  alias IxwayWorker.Control.Runtime.Decision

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

  @doc false
  def configured?(module) do
    is_atom(module) and not is_nil(module) and Code.ensure_loaded?(module) and
      function_exported?(module, :profile, 0) and function_exported?(module, :read, 1) and
      function_exported?(module, :witness, 0) and function_exported?(module, :publish, 2)
  end

  @doc false
  def for_release(nil), do: {:ok, IxwayWorker.Control.Runtime.Disabled}

  def for_release(module) do
    if configured?(module), do: Decision.open(module), else: {:error, :refused}
  end

  @doc false
  def provision(%Decision{} = host), do: Decision.provision(host)
  def provision(module), do: module.provision()

  @doc false
  def review(%Decision{} = host, receipt, action, ctx),
    do: Decision.review(host, receipt, action, ctx)

  def review(module, receipt, action, ctx), do: module.review(receipt, action, ctx)

  # A release source supplies both observations atomically. Sampling the
  # checkpoint first can straddle a valid append and retire a live session.
  @doc false
  def current_custody?(%Decision{} = host, _checkpoint, receipt, ctx) do
    match?(
      {:ok, _},
      Decision.custody(host, receipt, ctx.identity, ctx.owner_epoch, ctx.inventory_sha256)
    )
  end

  # Module adapters have a separate exact-head verifier.
  def current_custody?(module, checkpoint, receipt, ctx) do
    with {:ok, %{sequence: n, sha256: sha} = head}
         when map_size(head) == 2 and is_integer(n) and n >= 0 <- checkpoint.(),
         true <- Recipe.digest?(sha) do
      custody?(module, receipt, ctx.identity, ctx.owner_epoch, ctx.inventory_sha256, head) ===
        true
    else
      _ -> false
    end
  end

  @doc false
  def custody?(%Decision{} = host, receipt, identity, epoch, inventory, head),
    do: Decision.custody?(host, receipt, identity, epoch, inventory, head)

  def custody?(module, receipt, identity, epoch, inventory, head),
    do: module.custody?(receipt, identity, epoch, inventory, head)
end
