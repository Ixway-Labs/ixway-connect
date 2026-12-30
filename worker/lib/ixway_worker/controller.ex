defmodule IxwayWorker.Controller do
  @moduledoc """
  Local opt-in owner for one physical Mac and one authenticated session.

  There is no startup configuration, network service or automatic recovery.
  The trusted coordinator must remain alive, supply independent local policy
  checks, present a durable witness for the one journal, and explicitly
  approve the reviewed runtime. No remote operation can change those choices.

  A report is valid only on its original pair of connections. A reconnect or
  restart is never a grant. A disputed execution survives every connection,
  including the last one. Resolve it by original attempt and independent
  evidence before enabling new work. See the worker integration guide.
  """

  use GenServer, restart: :temporary, shutdown: 20_000

  alias IxwayWorker.{Attachment, Channel, Journal, Recovery, Transport.Wire}
  alias IxwayWorker.Attachment.Recipe
  alias IxwayWorker.Controller.{Admission, Publication}

  @derive {Inspect, only: []}
  defstruct [:pid, :table, :latch]
  @opaque t :: %__MODULE__{}
  @type error :: {:error, atom()}

  @callbacks [
    consent?: 0,
    checkpoint: 0,
    publish: 1,
    verify: 2,
    confirm: 2,
    current: 2,
    authorize: 1,
    check: 0,
    drained?: 0
  ]
  @options Enum.sort([:channel, :journal_dir | Keyword.keys(@callbacks)])
  @runtime Enum.sort(
             ~w(stage directory helper helper_sha256 port identity owner_epoch inventory_sha256)a
           )

  @doc "Start closed. Never create, reset, unlock or silently adopt a missing journal."
  @spec start(keyword()) :: {:ok, t()} | error()
  def start(options), do: start(options, :direct)

  # The pipe backend never takes the direct reconciliation path, even
  # while the owner is proposing a receipt and acceptance is still queued.
  @doc false
  @spec start_for_runtime(keyword()) :: {:ok, t()} | error()
  def start_for_runtime(options), do: start(options, :pending)

  defp start(options, registration) do
    with true <- Keyword.keyword?(options) and Enum.sort(Keyword.keys(options)) == @options,
         cfg = Map.put(Map.new(options), :registration, registration),
         true <- Enum.all?(@callbacks, fn {name, n} -> is_function(cfg[name], n) end),
         true <- is_binary(cfg.journal_dir) and Keyword.keyword?(cfg.channel),
         true <- is_function(cfg.channel[:current?], 1),
         {:ok, pid} <-
           DynamicSupervisor.start_child(IxwayWorker.Supervisor, {__MODULE__, {self(), cfg}}) do
      GenServer.call(pid, :handle)
    else
      false ->
        {:error, :invalid_configuration}

      {:error, :max_children} ->
        {:error, :already_started}

      {:error, reason} when reason in [:checkpoint_mismatch, :consent_required] ->
        {:error, reason}

      _ ->
        {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  @doc false
  def start_link(args) do
    if self() == Process.whereis(IxwayWorker.Supervisor),
      do: GenServer.start_link(__MODULE__, args),
      else: {:error, :not_supervised}
  end

  @doc "One public P-256 point for enrollment. The TLS key never leaves its owner."
  @spec public_key(t()) :: {:ok, binary()} | error()
  def public_key(worker), do: call(worker, :public_key)

  @doc "Prove the pending channel key before installation without exporting it."
  @spec certification(t(), binary(), binary()) :: {:ok, binary()} | error()
  def certification(worker, challenge, digest),
    do: call(worker, {:certification, challenge, digest})

  @doc "Install one matching short-lived operator certificate."
  @spec install(t(), binary()) :: {:ok, String.t()} | error()
  def install(worker, der), do: call(worker, {:install, der})

  @doc """
  Let the runtime owner hold one accepted receipt before review. This checks the
  independent checkpoint and keeps both transport and admission closed.
  """
  @spec accept(t(), map()) :: {:ok, Channel.window(), Journal.checkpoint()} | error()
  def accept(worker, receipt), do: call(worker, {:accept, receipt})

  @doc "Inspect the pinned plan without installing, starting or loading its runtime."
  @spec preview(t(), keyword()) :: {:ok, map()} | error()
  def preview(worker, opts), do: call(worker, {:preview, opts}, 65_000)

  @doc "Install and start only the exact plan after all separate approval decisions."
  @spec apply_plan(t(), String.t(), [atom()]) :: {:ok, map()} | error()
  def apply_plan(worker, sha, actions), do: call(worker, {:apply, sha, actions}, 65_000)

  @doc "Explicitly load the approved model on the owned child."
  @spec load(t(), String.t()) :: {:ok, map()} | error()
  def load(worker, sha), do: call(worker, {:load, sha}, 35_000)

  @doc "Obtain current runtime observations for local review. This grants no authority."
  @spec doctor(t()) :: {:ok, map()} | error()
  def doctor(worker), do: call(worker, :doctor, 20_000)

  @doc "Bind the approved runtime, then dial two outbound links with admission closed."
  @spec connect(t(), map(), map(), pos_integer()) :: :ok | error()
  def connect(worker, receipt, identity, epoch),
    do: call(worker, {:connect, receipt, identity, epoch, false}, 12_000)

  @doc "Dial for reconciliation only, without installing or binding any runtime."
  @spec connect_status(t(), map(), map(), pos_integer()) :: :ok | error()
  def connect_status(worker, receipt, identity, epoch),
    do: call(worker, {:connect, receipt, identity, epoch, true}, 12_000)

  @doc "Publish one new observation. Link changes require explicit fresh resumption."
  @spec report(t(), map(), :manual | :sample | :automatic) :: :ok | error()
  def report(worker, observation, mode) when mode in [:manual, :sample, :automatic],
    do: call(worker, {:report, observation, mode, Admission.revision(worker)}, 12_000)

  def report(_, _, _), do: {:error, :invalid_report}

  @doc "Invalidate admission immediately, then request a bounded drain or cancellation."
  @spec withdraw(t(), atom()) :: :ok | error()
  defdelegate withdraw(worker, reason), to: Admission

  # The installed session owner may also request one best-effort denial.
  # Success acknowledges only the local fence, never remote delivery.
  @doc false
  @spec withdraw_offer(t(), :paused | :draining) :: :ok | error()
  def withdraw_offer(worker, reason) when reason in [:paused, :draining] do
    if :ets.lookup(worker.table, :runtime_owner) == [{:runtime_owner, self()}],
      do: Publication.withdraw_offer(worker, reason),
      else: {:error, :not_authorized}
  catch
    _, _ -> {:error, :unavailable}
  end

  def withdraw_offer(_, _), do: {:error, :unsupported_reason}

  @doc "Get local health without request content, paths, certificates or identifiers."
  @spec status(t()) :: {:ok, map()} | error()
  def status(worker), do: call(worker, :status)

  @doc "Restricted reconciliation queries for the trusted local coordinator."
  @spec holds(t()) :: {:ok, [map()]} | error()
  def holds(worker), do: call(worker, :holds)

  @doc "Withhold admission before consulting the independent custody verifier."
  @spec verify(t(), map(), binary()) :: Journal.receipt()
  def verify(worker, query, reference) do
    with :ok <- withdraw(worker, :paused), do: call(worker, {:verify, query, reference})
  end

  @doc "Retire links and close this controller. Outstanding holds remain durable."
  @spec stop(t()) :: :ok | error()
  def stop(worker) do
    withdraw(worker, :offline)
    GenServer.stop(worker.pid, :normal, 20_000)
  catch
    _, _ -> {:error, :unavailable}
  end

  defp call(%__MODULE__{pid: pid}, message, timeout \\ 8_000) do
    GenServer.call(pid, message, timeout)
  catch
    _, _ -> {:error, :unavailable}
  end

  @impl true
  def init({owner, cfg}) do
    Process.flag(:trap_exit, true)
    Process.flag(:sensitive, true)
    Process.monitor(owner)

    worker = %__MODULE__{
      pid: self(),
      table: :ets.new(__MODULE__, [:protected]),
      latch: :atomics.new(3, [])
    }

    if cfg.registration == :pending, do: :ets.insert(worker.table, {:runtime_owner, owner})
    consent? = cfg.consent?
    cfg = %{cfg | consent?: fn -> Process.alive?(owner) and consent?.() === true end}

    with true <- Admission.allowed?(worker, cfg.consent?),
         {:ok, journal} <-
           Journal.start_link(
             directory: cfg.journal_dir,
             publish: cfg.publish,
             verify: cfg.verify,
             authorize: &Admission.authorize(worker, cfg.authorize, &1)
           ) do
      initialize(owner, cfg, worker, journal)
    else
      false -> {:stop, :consent_required}
      _ -> {:stop, :journal_unavailable}
    end
  end

  defp initialize(owner, cfg, worker, journal) do
    current? = cfg.channel[:current?]

    opts =
      Keyword.replace!(cfg.channel, :current?, fn receipt ->
        Admission.allowed?(worker, cfg.consent?) and current?.(receipt) === true
      end)

    with {:ok, _} <- Admission.check_head(journal, cfg),
         true <- Admission.allowed?(worker, cfg.consent?),
         {:ok, channel} <- Channel.start_link(opts) do
      Process.send_after(self(), :check_consent, 500)

      {:ok,
       %{
         owner: owner,
         worker: worker,
         journal: journal,
         cfg: cfg,
         channel: channel,
         installed: false,
         accepted: cfg.registration,
         runtime: nil,
         plan: nil,
         identity: nil,
         gate: nil,
         retired: nil,
         status_only: false
       }}
    else
      error ->
        stop_child(journal)

        if error == {:error, :checkpoint_mismatch},
          do: {:stop, :checkpoint_mismatch},
          else: {:stop, :unavailable}
    end
  end

  @impl true
  def format_status(status), do: Map.new(status, fn {key, _} -> {key, :redacted} end)

  @impl true
  def handle_call(:handle, {owner, _}, %{owner: owner} = state),
    do: {:reply, {:ok, state.worker}, state}

  def handle_call(:status, _, state), do: reply(state, Publication.status(state))

  def handle_call(:holds, _, state) do
    case Journal.holds(state.journal) do
      holds when is_list(holds) -> reply(state, {:ok, holds})
      error -> reply(state, error)
    end
  end

  def handle_call({:verify, query, ref}, _, state) do
    result =
      with {:ok, _} <- Admission.check_head(state.journal, state.cfg),
           :ok <- Wire.validate(:status_query, query) do
        Journal.verify(state.journal, query, ref)
      end

    reply(state, result)
  end

  def handle_call(
        {:accept, receipt},
        {owner, _},
        %{owner: owner, installed: true, accepted: :pending, gate: nil, runtime: nil} = state
      ) do
    with true <- Admission.allowed?(state.worker, state.cfg.consent?),
         {:ok, head} <- Admission.check_head(state.journal, state.cfg),
         {:ok, window} <- Channel.accept(state.channel, receipt) do
      reply(%{state | accepted: receipt}, {:ok, window, head})
    else
      _ -> reply(state, {:error, :invalid_session})
    end
  end

  def handle_call(message, _, state) do
    if Admission.allowed?(state.worker, state.cfg.consent?) do
      dispatch(message, state)
    else
      Admission.withdraw(state.worker, :revoked)
      reply(state, {:error, :withdrawn})
    end
  end

  defp dispatch(:public_key, state), do: reply(state, Channel.public_key(state.channel))

  defp dispatch({:certification, challenge, digest}, %{installed: false, gate: nil} = state),
    do: reply(state, Channel.certification(state.channel, challenge, digest))

  defp dispatch({:install, der}, state) do
    case Channel.install(state.channel, der) do
      {:ok, _} = result -> reply(%{state | installed: true}, result)
      error -> reply(state, error)
    end
  end

  defp dispatch({:preview, opts}, %{installed: true, runtime: nil, gate: nil} = state)
       when state.accepted != :pending do
    %{worker: worker, journal: journal, cfg: cfg} = state

    with true <- Keyword.keyword?(opts) and Enum.sort(Keyword.keys(opts)) == @runtime,
         true <- Recipe.template?(opts[:identity]) and enrolled?(cfg.channel, opts[:identity]),
         [] <- Journal.holds(journal),
         {:ok, _} <- Admission.check_head(journal, cfg),
         options =
           [
             check: fn ->
               if Admission.allowed?(worker, cfg.consent?),
                 do: cfg.check.(),
                 else: {:error, :ineligible}
             end,
             drained?: fn -> Journal.holds(journal) == [] and cfg.drained?.() === true end
           ] ++ opts,
         {:ok, plan} <- Attachment.preview(options),
         {:ok, runtime} <- Attachment.start_link(options) do
      reply(%{state | runtime: runtime, plan: plan}, {:ok, plan})
    else
      {:error, _} = error -> reply(state, error)
      [_ | _] -> reply(state, {:error, :unresolved_hold})
      _ -> reply(state, {:error, :invalid_plan})
    end
  end

  defp dispatch({:apply, sha, approvals}, %{plan: %{sha256: sha}, gate: nil} = state),
    do: reply(state, Attachment.apply_plan(state.runtime, sha, approvals))

  defp dispatch({:load, sha}, %{plan: %{sha256: sha}, gate: nil} = state),
    do: reply(state, Attachment.load(state.runtime, sha))

  defp dispatch(:doctor, %{runtime: pid} = state) when is_pid(pid),
    do: reply(state, Attachment.doctor(pid))

  defp dispatch(
         {:connect, receipt, id, epoch, status_only},
         %{gate: nil, installed: true} = state
       ) do
    %{worker: worker, cfg: cfg} = state

    with true <- state.accepted == :direct or (not status_only and state.accepted === receipt),
         true <- Wire.current?(id, receipt) and enrolled?(cfg.channel, id),
         true <- epoch in 1..9_007_199_254_740_991,
         {:ok, _} <- Admission.check_head(state.journal, cfg),
         {:ok, callbacks} <- bind(state, id, epoch, status_only),
         {:ok, gate} <-
           Recovery.start_link(
             identity: id,
             owner_epoch: epoch,
             current: &Admission.current(worker, cfg, &1, &2),
             close: fn reason -> send(worker.pid, {:retire, reason}) end
           ) do
      case Channel.connect(state.channel, receipt, id, callbacks) do
        :ok ->
          :ets.insert(
            worker.table,
            {:binding, gate, Recovery.guard(gate), state.runtime, state.channel}
          )

          reply(%{state | identity: id, gate: gate, status_only: status_only}, :ok)

        error ->
          stop_child(gate)
          reply(state, error)
      end
    else
      _ -> reply(state, {:error, :invalid_binding})
    end
  end

  defp dispatch({:report, report, mode, revision}, %{gate: pid} = state) when is_pid(pid),
    do: reply(state, Publication.report(state, report, mode, revision))

  defp dispatch(_, state), do: reply(state, {:error, :invalid_state})

  defp enrolled?(cfg, id) do
    id["resource_id"] == "mac-" <> cfg[:device_id] and
      id["public_key_sha256"] == cfg[:public_key_sha256] and
      id["fence"]["device_id"] == cfg[:device_id] and
      id["fence"]["installation_id"] == cfg[:installation_id]
  end

  defp bind(%{runtime: nil, journal: journal}, _, _, true),
    do: {:ok, Admission.status_only(journal)}

  defp bind(%{plan: %{owner_epoch: epoch} = plan} = state, id, epoch, false) do
    with :ok <- Admission.current(state.worker, state.cfg, id, epoch),
         [] <- Journal.holds(state.journal),
         {:ok, %{phase: phase, engine_port: port, runtime_boot_id: boot}}
         when phase in [:loaded, :bound] <-
           Attachment.status(state.runtime),
         true <- plan.endpoint == {{127, 0, 0, 1}, port} and Recipe.matches?(plan, boot, id),
         :ok <- Attachment.bind(state.runtime, id) do
      Admission.callbacks(state, id, epoch, port)
    else
      _ -> {:error, :invalid_binding}
    end
  end

  defp bind(_, _, _, _), do: {:error, :invalid_binding}

  defp reply(state, value), do: {:reply, value, state}

  @impl true
  def handle_info({:DOWN, _, :process, owner, _}, %{owner: owner} = state),
    do: {:stop, :normal, state}

  def handle_info({:withdraw_offer, reason, wall, mono}, state)
      when reason in [:paused, :draining] do
    Publication.notify_withdrawal(state, reason, wall, mono)
    {:noreply, state}
  end

  def handle_info(:check_consent, %{retired: nil} = state) do
    if Admission.allowed?(state.worker, state.cfg.consent?) do
      Process.send_after(self(), :check_consent, 500)
    else
      Admission.withdraw(state.worker, :revoked)
    end

    {:noreply, state}
  end

  def handle_info({:EXIT, pid, _}, %{channel: pid} = state) do
    if is_nil(state.retired), do: Admission.withdraw(state.worker, :offline)
    {:noreply, state}
  end

  def handle_info({:retire, reason}, %{retired: nil} = state) do
    :atomics.put(state.worker.latch, 2, 1)
    Channel.close(state.channel)
    if state.runtime, do: Attachment.disconnect(state.runtime)
    {:noreply, %{state | retired: reason}}
  end

  def handle_info({:EXIT, pid, _}, state) when pid in [state.journal, state.runtime, state.gate],
    do: {:stop, :normal, state}

  def handle_info(_, state), do: {:noreply, state}

  @impl true
  def terminate(_, state) do
    Admission.withdraw(state.worker, :offline)
    Channel.close(state.channel)
    stop_child(state.gate)
    if state.runtime, do: Attachment.disconnect(state.runtime)
    stop_child(state.runtime)
    stop_child(state.journal)
  end

  defp stop_child(pid) when is_pid(pid) do
    GenServer.stop(pid, :normal, 3000)
  catch
    :exit, _ -> :ok
  end

  defp stop_child(_), do: :ok
end
