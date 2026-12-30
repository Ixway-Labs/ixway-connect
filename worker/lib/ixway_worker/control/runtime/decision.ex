defmodule IxwayWorker.Control.Runtime.Decision do
  @moduledoc """
  A worker-local decision host over separately provisioned evidence.

  The release pins the source. Capture the site and runtime once. Every
  later observation must match that profile. Read the protected records
  again before each operation, provider submission and custody decision.
  This host never chooses an engine from a request or grants itself access.
  """

  alias IxwayWorker.Attachment.{Plan, Recipe}
  alias IxwayWorker.Control.Runtime.{Input, Records}
  alias IxwayWorker.Transport.Wire

  @derive {Inspect, only: []}
  @enforce_keys [:source, :profile, :digest]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{}
  @deny {:error, :refused}

  @doc false
  @spec open(module()) :: {:ok, t()} | {:error, :refused}
  def open(source) do
    Input.run(
      fn ->
        profile = Input.profile(source)
        host = %__MODULE__{source: source, profile: profile, digest: Input.digest(profile)}
        Records.owner(host)
        {:ok, host}
      end,
      @deny
    )
  end

  def provision(host) do
    with {:ok, head} <- Input.run(fn -> {:ok, Records.checkpoint(host)} end, @deny),
         do: options(host, head)
  end

  defp options(host, head) do
    cursor = make_ref()

    channel =
      Keyword.put(host.profile.channel, :current?, fn receipt ->
        Input.run(fn -> Records.session(host) === receipt end, false)
      end)

    {:ok,
     [
       channel: channel,
       journal_dir: host.profile.journal_dir,
       consent?: fn -> Input.run(fn -> Records.owner(host).consent end, false) end,
       checkpoint: fn -> Input.run(fn -> {:ok, Records.checkpoint(host)} end, @deny) end,
       publish: fn next -> publish(host, cursor, head, next) end,
       verify: fn query, reference -> verify(host, query, reference) end,
       confirm: fn assignment, facts -> confirm(host, assignment, facts) end,
       current: fn id, epoch -> current(host, id, epoch) end,
       authorize: fn assignment -> authorize(host, assignment) end,
       check: fn -> capacity(host, %{phase: :active}) end,
       drained?: fn -> Input.run(fn -> Records.drained?(host) end, false) end
     ]}
  end

  # During installation, a load or a delayed socket check, revalidate
  # the already approved plan at each Attachment guard, including its
  # original pins. Preview is the only phase that needs no apply approval.
  def capacity(host, ctx) do
    Input.run(
      fn ->
        receipt = Records.session(host)
        inventory = inventory(host, receipt, ctx)
        {facts, _, _} = Records.capacity(host, inventory)
        {:ok, facts}
      end,
      @deny
    )
  end

  defp inventory(host, receipt, %{phase: :active}),
    do: Records.preview(host, receipt)[:inventory_sha256]

  defp inventory(host, receipt, %{phase: :bound} = ctx),
    do: Records.observed(host, receipt, ctx).binding.inventory_sha256

  defp inventory(host, receipt, %{phase: phase} = ctx)
       when phase in [:previewed, :started, :loaded] do
    plan = Records.approved(host, receipt)
    :ok = Records.same_plan(plan, ctx)
    plan.inventory_sha256
  end

  def review(host, receipt, action, ctx) do
    Input.run(fn -> {:ok, decide(host, receipt, action, ctx)} end, @deny)
  end

  defp decide(host, receipt, :preview, %{phase: :active}), do: Records.preview(host, receipt)

  defp decide(host, receipt, action, ctx) when action in [:apply, :load] do
    true = {action, ctx.phase} in [{:apply, :previewed}, {:load, :started}]
    plan = Records.approved(host, receipt)
    :ok = Records.same_plan(plan, ctx)

    if action == :apply,
      do: %{plan_sha256: plan.sha256, approvals: plan.approvals},
      else: %{plan_sha256: plan.sha256}
  end

  defp decide(host, receipt, :bind, %{phase: :loaded} = ctx),
    do: Records.observed(host, receipt, ctx).binding

  defp decide(host, receipt, op, %{phase: :bound} = ctx) when op in [:sample, :resume],
    do: Records.activation(host, receipt, ctx, op)

  def custody?(host, receipt, id, epoch, inventory, head),
    do: custody(host, receipt, id, epoch, inventory) === {:ok, head}

  @doc false
  def custody(host, receipt, id, epoch, inventory) do
    Input.run(
      fn ->
        binding = Records.deployment(host, receipt).binding
        true = binding.identity === id and binding.owner_epoch === epoch
        true = binding.inventory_sha256 === inventory
        Records.witness(host, receipt, binding)
      end,
      @deny
    )
  end

  defp checked(host, id, epoch) do
    receipt = Records.session(host)
    %{binding: binding, resident_bytes: size} = Records.deployment(host, receipt)
    true = binding.identity === id and binding.owner_epoch === epoch
    {:ok, _head} = Records.witness(host, receipt, binding)
    {facts, reason, _} = Records.capacity(host, binding.inventory_sha256)

    if reason == :idle do
      cfg = %{check: fn -> {:ok, facts} end, inventory_sha256: binding.inventory_sha256}
      :ok = Plan.guard(cfg, {:loaded, size})
      {:ok, binding}
    else
      {:error, reason}
    end
  end

  defp current(host, id, epoch) do
    Input.run(
      fn ->
        case checked(host, id, epoch) do
          {:ok, _} -> :ok
          {:error, _} = error -> error
        end
      end,
      {:error, :revoked}
    )
  end

  defp authorize(host, assignment) do
    Input.run(
      fn ->
        {:ok, binding} = checked(host, assignment["identity"], assignment["owner_epoch"])
        Records.task(host, assignment, binding)
      end,
      {:error, :not_authorized}
    )
  end

  # Only the serial journal process publishes. Keep an extra local
  # consistency check in that writer, seeded from the independent head.
  # A new writer must provision again. The cursor cannot certify an update.
  defp publish(host, cursor, initial, next) do
    previous = Process.get(cursor, initial)

    result =
      Input.run(
        fn ->
          ^previous = Records.checkpoint(host)
          ^next = Records.head(next)
          true = next.sequence == previous.sequence + 1
          {:ok, ^next} = host.source.publish(previous, next)
          ^next = Records.checkpoint(host)
          :ok
        end,
        {:error, :unconfirmed}
      )

    if result == :ok, do: Process.put(cursor, next)
    result
  end

  defp verify(host, query, reference) do
    Input.run(
      fn ->
        true = is_binary(reference) and byte_size(reference) in 1..128
        sha = Recipe.sha(reference)
        %{reference_sha256: ^sha, verdict: verdict} = Records.physical(host, query)
        {:ok, verdict}
      end,
      {:error, :verification_required}
    )
  end

  defp confirm(host, assignment, %{status: code, stream: stream} = facts)
       when map_size(facts) == 2 and code in 200..299 and is_boolean(stream) do
    Input.run(
      fn ->
        {:ok, digest} = Wire.digest(assignment)

        query = %{
          "schema_version" => 2,
          "assignment_sha256" => digest,
          "attempt_id" => assignment["attempt_id"]
        }

        %{verdict: :completed, assignment: ^assignment} = Records.physical(host, query)
        :completed
      end,
      :unknown
    )
  end

  defp confirm(_, _, _), do: :unknown
end
