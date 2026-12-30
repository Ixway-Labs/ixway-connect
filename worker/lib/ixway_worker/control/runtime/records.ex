defmodule IxwayWorker.Control.Runtime.Records do
  @moduledoc false

  alias IxwayWorker.Attachment.{Plan, Recipe}
  alias IxwayWorker.Control.Runtime.{Input, Policy}
  alias IxwayWorker.Transport.Wire

  @pin Recipe.pins()
  @safe 9_007_199_254_740_991
  @withdrawals ~w(paused draining active asleep on_battery outside_schedule pressure thermal contention)a

  # These strict matches run inside Input.run/2. An absent record, extra
  # field or mismatch always aborts the entire decision.
  def owner(host) do
    %{consent: true, owner_sha256: owner, automatic_resume: enabled} =
      record = Input.read(host, :owner)

    true = map_size(record) == 3 and owner === host.profile.owner_sha256 and is_boolean(enabled)
    record
  end

  def session(host) do
    owner(host)
    receipt = Input.read(host, :session)
    true = Policy.enrolled?(host.profile.channel, receipt["channel_sha256"], receipt)
    true = (receipt["expires_at_ms"] - System.system_time(:millisecond)) in 1..900_000
    receipt
  end

  def preview(host, receipt) do
    ^receipt = session(host)

    %{receipt: ^receipt, identity: _, inventory_sha256: _, owner_epoch: _} =
      template = Input.read(host, :plan)

    true = map_size(template) == 4
    options = host.profile.runtime |> Map.merge(Map.delete(template, :receipt)) |> Map.to_list()
    true = Policy.template?(options, receipt)
    options
  end

  def approved(host, receipt) do
    plan = host |> preview(receipt) |> Map.new() |> Plan.describe()
    expected = %{receipt: receipt, plan_sha256: plan.sha256, approvals: plan.approvals}
    ^expected = Input.read(host, :approval)
    plan
  end

  def same_plan(plan, ctx) do
    true = ctx.plan_sha256 === plan.sha256 and ctx.approvals === plan.approvals
    true = ctx.template === plan.identity and ctx.owner_epoch === plan.owner_epoch
    true = ctx.inventory_sha256 === plan.inventory_sha256
    :ok
  end

  def deployment(host, receipt) do
    plan = approved(host, receipt)

    %{
      identity: id,
      resident_bytes: size,
      operator_resume: automatic,
      posture: :approved,
      authorized: true,
      context_tokens: context,
      owner_epoch: _,
      plan_sha256: _,
      inventory_sha256: _
    } =
      record = Input.read(host, :deployment)

    true = map_size(record) == 9 and is_boolean(automatic) and context === @pin.context_tokens
    true = size in 1..@safe
    binding = Map.take(record, [:identity, :plan_sha256, :inventory_sha256, :owner_epoch])

    ctx = %{
      template: plan.identity,
      runtime_boot_id: id["fence"]["runtime_boot_id"],
      owner_epoch: plan.owner_epoch,
      inventory_sha256: plan.inventory_sha256,
      plan_sha256: plan.sha256
    }

    true = Policy.binding?(ctx, binding, receipt)
    %{plan: plan, binding: binding, resident_bytes: size, operator_resume: automatic}
  end

  def observed(host, receipt, ctx) do
    deployment = deployment(host, receipt)
    :ok = same_plan(deployment.plan, ctx)
    id = deployment.binding.identity
    true = ctx.resident_bytes === deployment.resident_bytes
    true = ctx.runtime_boot_id === id["fence"]["runtime_boot_id"]
    true = ctx.phase == :loaded or (ctx.phase == :bound and ctx.identity === id)
    deployment
  end

  def capacity(host, inventory) do
    sample = Input.observation(host, :capacity)

    %{
      inventory_sha256: ^inventory,
      reason: reason,
      normal_pressure: normal,
      memory_limit_bytes: memory,
      storage_limit_bytes: storage,
      disk_free_bytes: disk
    } = sample.value

    true = map_size(sample.value) == 6 and is_boolean(normal)
    true = reason in [:idle | @withdrawals] and (reason != :idle or normal)
    true = memory in 1..@safe and storage in 1..@safe and disk in 0..@safe

    facts =
      sample.value
      |> Map.delete(:reason)
      |> Map.merge(%{
        eligible: reason == :idle,
        observed_at_ms: sample.observed_at_ms,
        observed_mono_ms: sample.observed_mono_ms
      })

    {facts, reason, sample.valid_for_ms}
  end

  def activation(host, receipt, ctx, operation) do
    deployment = observed(host, receipt, ctx)
    {facts, reason, lifetime} = capacity(host, ctx.inventory_sha256)
    %{mode: mode, report: report} = decision = Input.read(host, :activation)
    true = map_size(decision) == 2
    :ok = Wire.validate(:availability, report)
    true = report["identity"] === ctx.identity and report["reason"] == Atom.to_string(reason)
    true = report["owner_resume"] === owner(host).automatic_resume
    true = report["operator_resume"] === deployment.operator_resume
    true = report["observed_at_ms"] == facts.observed_at_ms and report["valid_for_ms"] <= lifetime

    case {operation, mode} do
      {:sample, :sample} ->
        report

      {:resume, :manual} when reason == :idle ->
        decision

      {:resume, :automatic} when reason == :idle ->
        true = report["owner_resume"] and report["operator_resume"]
        decision
    end
  end

  def task(host, assignment, binding) do
    true = Recipe.valid?(binding.identity, binding.owner_epoch, assignment)
    {:ok, digest} = Wire.digest(assignment)

    expected = %{
      assignment_sha256: digest,
      attempt_id: assignment["attempt_id"],
      plan_sha256: binding.plan_sha256,
      authorized: true,
      model: @pin.model,
      workload: @pin.workload,
      context_tokens: @pin.context_tokens,
      data_class: :synthetic,
      task_floor: 100,
      max_cost_micros: 0
    }

    ^expected = Input.read(host, {:task, digest})
    :ok
  end

  def checkpoint(host), do: head(Input.witness(host, :checkpoint))

  def head(%{sequence: n, sha256: sha} = head) when map_size(head) == 2 and n in 0..@safe do
    true = Recipe.digest?(sha)
    head
  end

  def witness(host, receipt, binding) do
    {checkpoint, custody} = Input.witness(host, :custody)
    head = head(checkpoint)
    expected = Map.merge(binding, %{receipt: receipt, checkpoint: head, exclusive_engine: true})
    ^expected = custody
    {:ok, head}
  end

  def drained?(host) do
    expected = %{resource_id: resource(host), checkpoint: checkpoint(host), drained: true}
    ^expected = Input.read(host, :drain)
    true
  end

  # The original assignment can belong to a prior session. Its full digest
  # and physical resource must still match. No live request can invent a
  # missing record or provide its own terminal verdict.
  def physical(host, query) do
    :ok = Wire.validate(:status_query, query)

    %{
      assignment: original,
      verdict: verdict,
      reference_sha256: reference,
      checkpoint: head,
      independently_verified: true
    } = proof = Input.read(host, {:physical, query["assignment_sha256"]})

    true = map_size(proof) == 5 and verdict in [:completed, :cancelled, :not_started]
    :ok = Wire.check_receipt(:status_query, query, original)
    true = Recipe.digest?(reference)
    ^head = checkpoint(host)
    id = original["identity"]
    true = id["resource_id"] == resource(host)
    true = id["fence"]["device_id"] == host.profile.channel[:device_id]
    true = id["fence"]["installation_id"] == host.profile.channel[:installation_id]
    proof
  end

  defp resource(host), do: "mac-" <> host.profile.channel[:device_id]
end
