defmodule IxwayWorker.Recovery do
  @moduledoc """
  Local, fail-closed consent and ownership gate for one verified deployment.

  Start a fresh temporary gate on every binding or owner epoch change. Pass
  guard/1 to authorizers on both Journal and Bridge. The short current/2
  callback checks the exact approved identity and epoch against independent
  current local state, including fresh owner signals and authority. It must
  not call back into this process, the journal or a network.

  Journal custody outlives this process. Admission starts closed and cannot
  resume over a disputed attempt. Only an explicit local action may request
  manual resumption. Automatic resumption requires both opt-ins before and
  after an eligible transient interruption. A reconnect is never consent.
  """

  use GenServer, restart: :temporary

  alias IxwayWorker.{Journal, Transport.Wire}

  @window 5000
  @transient ~w(active asleep on_battery outside_schedule pressure thermal contention)a
  @reasons @transient ++ ~w(paused missing_signal revoked draining blocked offline)a
  @drain ~w(active paused outside_schedule draining)a
  @derive {Inspect, only: []}
  defstruct [:pid, :table, :identity, :epoch, :current]

  @opaque guard :: %__MODULE__{}
  @type error :: {:error, atom()}

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(options), do: GenServer.start_link(__MODULE__, options)

  @doc "Get a read-only admission snapshot handle before starting the journal."
  @spec guard(pid()) :: guard()
  def guard(pid), do: GenServer.call(pid, :guard)

  @doc "Open only after independently verifying the journal checkpoint and consent."
  @spec resume(pid(), pid(), Journal.checkpoint(), map(), :manual | :automatic) :: :ok | error()
  def resume(pid, journal, checkpoint, report, mode) when mode in [:manual, :automatic],
    do: GenServer.call(pid, {:resume, journal, checkpoint, report, mode})

  @doc "Publish a fresh locally observed report. A report cannot open a closed gate."
  @spec sample(pid(), map()) :: :ok | error()
  def sample(pid, report), do: GenServer.call(pid, {:sample, report})

  @doc "Immediately withhold admission, then signal a bounded drain or cancellation."
  @spec withdraw(pid(), atom()) :: :ok | error()
  def withdraw(pid, reason) when reason in @reasons, do: GenServer.call(pid, {:withdraw, reason})
  def withdraw(_, _), do: {:error, :unsupported_reason}

  @doc "Local coordinator status without request content, receipts or hardware names."
  @spec status(pid()) :: map()
  def status(pid), do: GenServer.call(pid, :status)

  @doc "Recheck a local assignment. A grant never reserves or releases a slot."
  @spec authorize(guard(), map()) :: :ok | error()
  def authorize(%__MODULE__{} = guard, assignment) do
    with :ok <- Wire.validate(:assignment, assignment),
         true <- assignment["identity"] == guard.identity,
         true <- assignment["owner_epoch"] == guard.epoch,
         true <- (assignment["deadline_ms"] - now()) in 1..300_000,
         [{:open, window}] <- :ets.lookup(guard.table, :open),
         true <- open?(window),
         :ok <- recheck(guard, window),
         true <- still_current?(guard, window, assignment) do
      :ok
    else
      _ -> {:error, :not_authorized}
    end
  catch
    _, _ -> {:error, :not_authorized}
  end

  defp still_current?(guard, %{latch: latch}, assignment) do
    case :ets.lookup(guard.table, :open) do
      [{:open, %{latch: ^latch} = current}] ->
        open?(current) and Process.alive?(guard.pid) and assignment["deadline_ms"] > now()

      _ ->
        false
    end
  end

  # Any synchronous denial latches immediately, before a notification can
  # wait in the control mailbox. All concurrent readers share this latch.
  defp recheck(guard, window) do
    case current(guard) do
      :ok ->
        :ok

      {:error, reason} = error ->
        if :atomics.exchange(window.latch, 1, 0) == 1 or reason == :revoked,
          do: send(guard.pid, {:lost, window.latch, reason})

        error
    end
  end

  defp current(guard) do
    case guard.current.(guard.identity, guard.epoch) do
      :ok -> :ok
      {:error, reason} when reason in @reasons -> {:error, reason}
      _ -> {:error, :missing_signal}
    end
  catch
    _, _ -> {:error, :missing_signal}
  end

  defp open?(w),
    do: :atomics.get(w.latch, 1) == 1 and w.expiry > now() and w.deadline > mono()

  @impl true
  def init(options) do
    identity = Keyword.get(options, :identity)
    epoch = Keyword.get(options, :owner_epoch)
    check = Keyword.get(options, :current)
    close = Keyword.get(options, :close)

    with :ok <- Wire.validate(:identity, identity),
         true <- epoch in 1..9_007_199_254_740_991,
         true <- is_function(check, 2) and is_function(close, 1) do
      guard = %__MODULE__{
        pid: self(),
        identity: identity,
        epoch: epoch,
        current: check,
        table: :ets.new(__MODULE__, [:set, :protected, read_concurrency: true])
      }

      {:ok,
       %{
         guard: guard,
         journal: nil,
         window: nil,
         sequence: 0,
         since: now(),
         reason: :paused,
         automatic: false,
         timer: nil,
         close: close
       }}
    else
      _ -> {:stop, :invalid_binding}
    end
  end

  @impl true
  def format_status(status), do: Map.new(status, fn {key, _} -> {key, :redacted} end)

  @impl true
  def handle_call(:guard, _, state), do: {:reply, state.guard, state}

  def handle_call(:status, _, state) do
    state = check_status(state)
    fresh = state.window != nil and open?(state.window)
    custody = if state.journal, do: Journal.holds(state.journal), else: :unknown

    {:reply,
     %{
       reason: state.reason,
       next_step: guidance(state, custody),
       owner_epoch: state.guard.epoch,
       sequence: state.sequence,
       fresh?: fresh,
       available?: fresh and custody == [],
       held?: custody != [],
       automatic?: state.automatic
     }, state}
  end

  # A trusted local revocation of this exact binding remains decisive even
  # when a report arrives late or the positive window has already expired.
  def handle_call({:resume, _, _, %{"reason" => "revoked"} = report, _}, _, state),
    do: revoke(state, report)

  def handle_call({:sample, %{"reason" => "revoked"} = report}, _, state),
    do: revoke(state, report)

  def handle_call({:resume, journal, checkpoint, report, mode}, _, state) do
    with :ok <- resumable(state, journal, mode, report),
         {:ok, remaining} <- validate(state, report),
         :ok <- current(state.guard),
         [] <- Journal.holds(journal),
         :ok <- Journal.activate(journal, state.guard.identity, state.guard.epoch, checkpoint) do
      if is_nil(state.journal), do: Process.monitor(journal)
      publish(%{state | journal: journal}, report, remaining)
    else
      {:error, :revoked} -> decline(state, :revoked)
      {:error, reason} when reason in @reasons -> decline(state, reason)
      {:error, _} = error -> {:reply, error, state}
      _ -> {:reply, {:error, :unresolved_hold}, state}
    end
  end

  def handle_call({:sample, report}, _, %{window: nil} = state) do
    case validate(state, report) do
      {:error, reason} when reason in @reasons -> decline(advance(state, report), reason)
      _ -> {:reply, {:error, :resume_required}, state}
    end
  end

  def handle_call({:sample, report}, _, state) do
    with true <- open?(state.window),
         {:ok, remaining} <- validate(state, report),
         :ok <- current(state.guard) do
      publish(state, report, remaining)
    else
      {:error, :stale_report} = error -> {:reply, error, state}
      {:error, reason} -> decline(advance(state, report), reason)
      false -> decline(state, :missing_signal)
    end
  end

  def handle_call({:withdraw, reason}, _, state), do: {:reply, :ok, close(state, reason)}

  @impl true
  def handle_info({:expire, sequence}, %{sequence: sequence, window: window} = state)
      when not is_nil(window),
      do: {:noreply, close(state, :missing_signal)}

  def handle_info({:lost, _, :revoked}, state), do: {:noreply, close(state, :revoked)}

  def handle_info({:lost, latch, reason}, %{window: %{latch: latch}} = state),
    do: {:noreply, close(state, reason)}

  def handle_info({:DOWN, _, :process, pid, _}, %{journal: pid} = state),
    do: {:stop, :normal, close(%{state | journal: nil}, :blocked)}

  def handle_info(_, state), do: {:noreply, state}

  defp guidance(%{reason: :revoked}, _), do: :reenroll
  defp guidance(_, [_ | _]), do: :reconcile_attempt
  defp guidance(_, {:error, _}), do: :check_journal
  defp guidance(%{reason: :idle}, []), do: :ready
  defp guidance(%{automatic: true}, []), do: :fresh_report
  defp guidance(_, _), do: :manual_resume

  defp check_status(%{window: nil} = state), do: state

  defp check_status(state) do
    case current(state.guard) do
      {:error, reason} -> close(state, reason)
      :ok -> if open?(state.window), do: state, else: close(state, :missing_signal)
    end
  end

  defp matches?(state, report) do
    Wire.validate(:availability, report) == :ok and report["identity"] == state.guard.identity
  end

  defp revoke(state, report) do
    if matches?(state, report),
      do: decline(advance(state, report), :revoked),
      else: decline(state, :blocked)
  end

  defp advance(state, report) do
    if matches?(state, report),
      do: %{
        state
        | sequence: max(state.sequence, report["sequence"]),
          automatic: state.automatic and opted?(report)
      },
      else: state
  end

  defp resumable(state, journal, mode, report) do
    cond do
      state.window != nil -> {:error, :already_open}
      state.reason == :revoked -> {:error, :revoked}
      not is_pid(journal) or node(journal) != node() -> {:error, :invalid_journal}
      state.journal != nil and journal != state.journal -> {:error, :changed_journal}
      mode == :manual -> :ok
      state.automatic and state.reason in @transient and opted?(report) -> :ok
      true -> {:error, :explicit_resume_required}
    end
  end

  defp validate(state, report) do
    if matches?(state, report) do
      observed = report["observed_at_ms"]
      elapsed = now() - observed
      remaining = min(@window, report["valid_for_ms"]) - elapsed

      cond do
        report["sequence"] <= state.sequence -> {:error, :stale_report}
        observed < state.since or elapsed < 0 or remaining <= 0 -> {:error, :missing_signal}
        not report["available"] -> {:error, reason(report["reason"])}
        true -> {:ok, mono() + remaining}
      end
    else
      {:error, :blocked}
    end
  end

  defp reason(name), do: Enum.find(@reasons, :blocked, &(Atom.to_string(&1) == name))

  defp opted?(%{"owner_resume" => true, "operator_resume" => true}), do: true
  defp opted?(_), do: false

  defp publish(state, report, deadline) do
    sequence = report["sequence"]
    expiry = report["observed_at_ms"] + min(@window, report["valid_for_ms"])
    latch = if state.window, do: state.window.latch, else: new_latch()
    window = %{deadline: deadline, expiry: expiry, latch: latch}
    remaining = min(expiry - now(), deadline - mono())

    if remaining > 0 and open?(window) do
      if state.timer, do: Process.cancel_timer(state.timer)
      timer = Process.send_after(self(), {:expire, sequence}, remaining)
      :ets.insert(state.guard.table, {:open, window})

      {:reply, :ok,
       %{
         state
         | reason: :idle,
           window: window,
           timer: timer,
           sequence: sequence,
           automatic: opted?(report)
       }}
    else
      decline(state, :missing_signal)
    end
  end

  defp new_latch do
    latch = :atomics.new(1, [])
    :atomics.put(latch, 1, 1)
    latch
  end

  defp decline(state, reason), do: {:reply, {:error, reason}, close(state, reason)}

  defp close(%{reason: :revoked} = state, _), do: state

  defp close(state, reason) do
    if state.window, do: :atomics.put(state.window.latch, 1, 0)
    :ets.delete(state.guard.table, :open)
    if state.timer, do: Process.cancel_timer(state.timer)
    mode = if reason in @drain, do: :drain, else: :cancel
    if state.journal, do: Journal.withdraw(state.journal, mode)
    if reason in [:revoked, :blocked, :offline], do: state.close.(reason)

    %{
      state
      | window: nil,
        reason: reason,
        since: now(),
        timer: nil,
        automatic: state.automatic and reason in @transient
    }
  end

  defp now, do: System.system_time(:millisecond)
  defp mono, do: System.monotonic_time(:millisecond)
end
