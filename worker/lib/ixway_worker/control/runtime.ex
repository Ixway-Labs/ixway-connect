defmodule IxwayWorker.Control.Runtime do
  @moduledoc """
  Opt-in control backend for a single locally supervised worker.

  The default release supplies no trusted local source and stays disabled.
  One stable session owner serializes actions. The pipe reader must end
  this owner or call stop/1 on EOF even if an action is blocked.
  """

  alias IxwayWorker.Control.Runtime.{Decision, Host, Policy, Release}
  alias IxwayWorker.Controller
  alias IxwayWorker.Controller.Admission

  @refused {:error, :refused}
  # Leave time within the 25 s control request for final authority checks.
  @bind_ms 22_000
  @registration_ms 6_000
  @derive {Inspect, only: []}
  defstruct [:owner, :table, :worker, :host, :cfg]
  @opaque t :: %__MODULE__{}

  @spec start(keyword()) :: {:ok, t()} | Controller.error()
  def start(channel) do
    with {:ok, host} <- Host.for_release(Release.source()), do: open(channel, host)
  end

  if Mix.env() == :test do
    @doc false
    def start_for_test(channel, host), do: open(channel, host)
  end

  # Compare, never merge. All values used to start the worker come from
  # the independent host, including the destination and pinned trust root.
  defp open(channel, host) do
    with {:ok, opts} <- Host.provision(host),
         true <- Keyword.keyword?(opts) and length(opts) == map_size(Map.new(opts)),
         cfg = Map.new(opts),
         true <- Policy.site?(cfg.channel, channel),
         true <- is_function(cfg.current, 2) and is_function(cfg.consent?, 0) do
      start_owner(cfg, host)
    else
      {:error, :disabled} -> {:error, :disabled}
      _ -> @refused
    end
  catch
    _, _ -> @refused
  end

  defp start_owner(cfg, host) do
    # Protected state disappears with the owner. Controller and admission
    # callbacks read it directly, never by waiting on the control mailbox.
    table = :ets.new(__MODULE__, [:protected])

    cfg =
      if is_struct(host, Decision) do
        %{cfg | check: fn -> Decision.capacity(host, :ets.lookup_element(table, :context, 2)) end}
      else
        cfg
      end

    h = %__MODULE__{
      owner: self(),
      table: table,
      host: host,
      cfg: cfg
    }

    put(h, %{phase: :prepared, nonce: nil})

    options = %{
      cfg
      | channel: Keyword.replace!(cfg.channel, :current?, &accepted?(h, &1)),
        consent?: fn -> live?(h) end,
        current: fn id, epoch ->
          with %{phase: :bound, identity: ^id, owner_epoch: ^epoch} = ctx <- context(h),
               :ok <- Policy.current(cfg, ctx),
               true <- live?(h) do
            :ok
          else
            {:error, _} = error -> error
            _ -> {:error, :revoked}
          end
        end
    }

    case Controller.start_for_runtime(Map.to_list(options)) do
      {:ok, worker} ->
        {:ok, %{h | worker: worker}}

      _ ->
        :ets.delete(h.table)
        @refused
    end
  end

  def public_key(h) do
    with %{phase: :prepared} <- owned(h),
         {:ok, _} = result <- Controller.public_key(h.worker) do
      result
    else
      _ -> @refused
    end
  end

  def certification(h, challenge, digest) do
    with %{phase: :prepared, nonce: nonce} = ctx <- owned(h),
         true <- nonce in [nil, {challenge, digest}],
         {:ok, _} = result <- Controller.certification(h.worker, challenge, digest) do
      put(h, %{ctx | nonce: {challenge, digest}})
      result
    else
      _ -> @refused
    end
  end

  def install(h, der) do
    with %{phase: :prepared, nonce: {_, _}} <- owned(h),
         {:ok, leaf} = result <- Controller.install(h.worker, der) do
      put(h, %{phase: :installed, leaf: leaf})
      result
    else
      _ -> @refused
    end
  end

  def accept(h, receipt) do
    with %{phase: :installed, leaf: leaf} <- owned(h),
         true <- Policy.enrolled?(h.cfg.channel, leaf, receipt),
         mono = mono(),
         start = now(),
         remaining = receipt["expires_at_ms"] - start,
         true <- remaining in 1..900_000,
         true <- h.cfg.channel[:current?].(receipt) do
      # Let the key owner verify this exact proposed session through its
      # normal current? callback. No action is current until it returns.
      deadline = mono + remaining

      :ets.insert(h.table, [
        {:session, receipt, start, deadline},
        {:context, %{phase: :accepting}}
      ])

      case Controller.accept(h.worker, receipt) do
        {:ok, window, head} ->
          :ets.insert(h.table, [
            {:session, receipt, start, min(window.deadline, deadline)},
            {:window, window.valid?, head},
            {:context, %{phase: :active}}
          ])

          if current?(h, receipt), do: :ok, else: refuse(h)

        _ ->
          refuse(h)
      end
    else
      _ -> @refused
    end
  catch
    _, _ -> refuse(h)
  end

  def current?(h, receipt) do
    cond do
      not accepted?(h, receipt) or not :ets.member(h.table, :window) ->
        false

      Admission.allowed?(h.worker, fn -> live?(h) end) and not Admission.retired?(h.worker) ->
        true

      true ->
        # A failed recheck retires this exact key immediately. Restoring a
        # local signal before the next timer tick cannot reopen admission.
        refuse(h)
        false
    end
  catch
    _, _ -> false
  end

  def operation(h, operation, body) do
    with %{phase: phase} = ctx when phase not in [:prepared, :installed] <- owned(h),
         [{:session, receipt, _, _}] <- :ets.lookup(h.table, :session),
         true <- current?(h, receipt),
         {:ok, reply, next} <- dispatch(operation, body, h, receipt, ctx),
         true <- put(h, next),
         true <- current?(h, receipt) do
      {:ok, reply}
    else
      _ -> refuse(h)
    end
  catch
    _, _ -> refuse(h)
  end

  def stop(h) do
    # Controller.stop flips the atomic withdrawal latch before any wait.
    Controller.stop(h.worker)
    if self() == h.owner, do: :ets.delete(h.table)
    :ok
  catch
    _, _ -> :ok
  end

  defp dispatch("preview", body, h, receipt, %{phase: :active} = ctx) when map_size(body) == 0 do
    with {:ok, opts} <- review(h, receipt, :preview, ctx),
         true <- Policy.template?(opts, receipt),
         {:ok, plan} <- Controller.preview(h.worker, opts) do
      reply = %{
        "plan_sha256" => plan.sha256,
        "storage_bytes" => plan.storage_bytes,
        "additional_free_bytes" => plan.additional_free_bytes
      }

      {:ok, reply,
       %{
         phase: :previewed,
         plan_sha256: plan.sha256,
         inventory_sha256: plan.inventory_sha256,
         template: plan.identity,
         owner_epoch: plan.owner_epoch,
         approvals: plan.approvals
       }}
    end
  end

  defp dispatch(
         "apply",
         %{"plan_sha256" => sha} = body,
         h,
         receipt,
         %{phase: :previewed, plan_sha256: sha} = ctx
       )
       when map_size(body) == 1 do
    with {:ok, decision} <- review(h, receipt, :apply, ctx),
         true <- Policy.approved?(ctx, :apply, decision),
         {:ok, %{phase: :started, sha256: ^sha, runtime_boot_id: boot}} when is_binary(boot) <-
           Controller.apply_plan(h.worker, sha, decision.approvals) do
      {:ok, %{"phase" => "started"}, Map.merge(ctx, %{phase: :started, runtime_boot_id: boot})}
    end
  end

  defp dispatch(
         "load",
         %{"plan_sha256" => sha} = body,
         h,
         receipt,
         %{phase: :started, plan_sha256: sha, runtime_boot_id: boot} = ctx
       )
       when map_size(body) == 1 do
    with {:ok, decision} <- review(h, receipt, :load, ctx),
         true <- Policy.approved?(ctx, :load, decision),
         {:ok, %{phase: :loaded, sha256: ^sha, runtime_boot_id: ^boot, resident_bytes: size}}
         when is_integer(size) and size > 0 <- Controller.load(h.worker, sha) do
      {:ok, %{"phase" => "loaded"}, Map.merge(ctx, %{phase: :loaded, resident_bytes: size})}
    end
  end

  defp dispatch("doctor", body, h, _, %{phase: phase} = ctx)
       when map_size(body) == 0 and phase in [:loaded, :bound] do
    with :ok <- observed(h, ctx) do
      {:ok, %{"phase" => Atom.to_string(phase), "resident_bytes" => ctx.resident_bytes}, ctx}
    end
  end

  defp dispatch("bind", body, h, receipt, %{phase: :loaded} = ctx) when map_size(body) == 0 do
    worker = h.worker
    revision = Admission.revision(worker)
    [{:session, ^receipt, _, expires}] = :ets.lookup(h.table, :session)
    deadline = min(expires, mono() + @bind_ms)

    with {:ok, decision} <- review(h, receipt, :bind, ctx),
         true <- Policy.binding?(ctx, decision, receipt),
         :ok <- observed(h, ctx),
         bound = Map.merge(ctx, %{phase: :bound, identity: decision.identity}),
         true <- Policy.witnessed?(h.host, h.cfg, receipt, bound),
         true <- put(h, bound),
         true <- current?(h, receipt),
         true <- Admission.valid?(worker, revision),
         :ok <-
           before_deadline(deadline, fn ->
             Controller.connect(worker, receipt, bound.identity, bound.owner_epoch)
           end),
         :ok <-
           before_deadline(min(deadline, mono() + @registration_ms), fn ->
             wait_for_pair(worker, revision)
           end),
         true <- current?(h, receipt),
         true <- Policy.witnessed?(h.host, h.cfg, receipt, bound),
         true <- Admission.valid?(worker, revision) and mono() < deadline do
      {:ok, %{}, bound}
    end
  end

  defp dispatch("sample", body, h, receipt, %{phase: :bound} = ctx) when map_size(body) == 0 do
    with {:ok, report} <- review(h, receipt, :sample, ctx),
         :ok <- Controller.report(h.worker, report, :sample) do
      {:ok, %{}, ctx}
    end
  end

  defp dispatch("resume", body, h, receipt, %{phase: :bound} = ctx) when map_size(body) == 0 do
    with {:ok, %{report: report, mode: mode} = decision}
         when mode in [:manual, :automatic] and map_size(decision) == 2 <-
           review(h, receipt, :resume, ctx),
         :ok <- Controller.report(h.worker, report, mode) do
      {:ok, %{}, ctx}
    end
  end

  defp dispatch(op, body, h, _, ctx) when op in ["pause", "drain"] and map_size(body) == 0 do
    reason = if op == "pause", do: :paused, else: :draining
    with :ok <- Controller.withdraw_offer(h.worker, reason), do: {:ok, %{}, ctx}
  end

  defp dispatch(_, _, _, _, _), do: @refused

  # Starting the dialer is asynchronous. Only a registered control/data
  # pair can produce connected?: true. Never use an availability report
  # as a probe or let a withdrawal during setup count as a successful bind.
  defp wait_for_pair(worker, revision) do
    with true <- Admission.valid?(worker, revision),
         {:ok, %{available?: false, fresh?: false, held?: false, status_only?: false} = state} <-
           Controller.status(worker) do
      case state do
        %{connected?: true, reason: :paused, next_step: :manual_resume} ->
          :ok

        %{connected?: false, reason: :offline} ->
          Process.sleep(100)
          wait_for_pair(worker, revision)

        _ ->
          @refused
      end
    else
      _ -> @refused
    end
  end

  # The controller keeps servicing consent and connection events while
  # the pipe owner waits. Its existing call timeouts may exceed our
  # remaining budget. Never accept a late reply, even on a timeout race.
  defp before_deadline(deadline, fun) do
    if mono() < deadline do
      task =
        Task.async(fn ->
          Process.flag(:sensitive, true)
          fun.()
        end)

      case Task.yield(task, max(0, deadline - mono())) do
        {:ok, :ok} ->
          if mono() < deadline, do: :ok, else: @refused

        nil ->
          Task.shutdown(task, :brutal_kill)
          @refused

        _ ->
          @refused
      end
    else
      @refused
    end
  end

  defp observed(h, %{phase: phase, runtime_boot_id: boot, resident_bytes: size, plan_sha256: sha}) do
    with {:ok, %{phase: ^phase, runtime_boot_id: ^boot, resident_bytes: ^size, sha256: ^sha}} <-
           Controller.doctor(h.worker),
         do: :ok
  end

  defp review(h, receipt, action, ctx) do
    with {:ok, _} = decision <- Host.review(h.host, receipt, action, ctx),
         true <- current?(h, receipt) do
      decision
    else
      _ -> @refused
    end
  end

  defp refuse(h) do
    Controller.withdraw(h.worker, :revoked)
    @refused
  end

  defp accepted?(h, receipt) do
    match?([{:session, ^receipt, _, _}], :ets.lookup(h.table, :session))
  end

  defp live?(h) do
    Process.alive?(h.owner) and h.cfg.consent?.() === true and authorized?(h, context(h)) and
      Process.alive?(h.owner)
  catch
    _, _ -> false
  end

  defp authorized?(_, %{phase: phase}) when phase in [:prepared, :installed], do: true

  defp authorized?(h, ctx) do
    [{:session, receipt, start, deadline}] = :ets.lookup(h.table, :session)

    h.cfg.channel[:current?].(receipt) === true and
      witnessed?(h, ctx, receipt) and
      mono() < deadline and now() >= start and now() < receipt["expires_at_ms"]
  end

  # These checks also run inside controller and channel callbacks. Use
  # only the local clock guard and independent host, never call back into
  # either process or the journal. After bind custody follows live appends.
  defp witnessed?(_, %{phase: :accepting}, _), do: true

  defp witnessed?(h, ctx, receipt) do
    [{:window, valid?, head}] = :ets.lookup(h.table, :window)

    current =
      if ctx.phase == :bound,
        do: Policy.custody?(h.host, h.cfg, receipt, ctx),
        else: h.cfg.checkpoint.() === {:ok, head}

    current and valid?.()
  end

  defp owned(h) do
    if h.owner == self() and Admission.allowed?(h.worker, fn -> live?(h) end), do: context(h)
  catch
    _, _ -> nil
  end

  defp put(h, value), do: :ets.insert(h.table, {:context, value})
  defp context(h), do: :ets.lookup_element(h.table, :context, 2)
  defp now, do: System.system_time(:millisecond)
  defp mono, do: System.monotonic_time(:millisecond)
end
