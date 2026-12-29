defmodule IxwayWorker.Journal do
  @moduledoc """
  Single local custody writer for one physical device, independent of links.

  Provision the directory once, outside the supervisor. Start closed on every
  boot. The coordinator verifies a complete external checkpoint, current
  deployment and fenced owner before activation. Reconnect is not activation.
  Use one child for all local aliases and connections.

  Admission durably records a content-free pending attempt before returning a
  ticket. A temporary task claims it once. The possible handoff is durable
  before the task may call an engine. Missing evidence, timeouts and process
  loss keep the slot held until matched independent evidence is reviewed.
  """

  use GenServer

  alias IxwayWorker.Journal.{Execution, Ledger, Store}
  alias IxwayWorker.Transport.Wire

  @retention 86_400_000
  @sweep_interval 60_000

  @type checkpoint :: %{sequence: non_neg_integer(), sha256: binary()}
  @type ticket :: %{journal: pid(), token: reference(), assignment: map()}
  @type handle :: %{journal: pid(), token: reference()}
  @type error :: {:error, atom()}
  @type receipt :: {:ok, map()} | error()

  @doc "First provisioning only. Requires a nonexistent path under a private directory."
  @spec initialize(Path.t()) :: :ok | error()
  def initialize(directory), do: Store.initialize(directory)

  @doc "Read a local checkpoint for independent comparison, not as proof of freshness."
  @spec inspect_head(Path.t()) :: {:ok, checkpoint()} | error()
  def inspect_head(directory), do: Store.inspect_head(directory)

  @doc """
  Offline recovery only. The custodian must exclude all writers and positively
  confirm and audit that the previous VM and worker have been fenced. A
  stale marker left after machine loss must never be cleared on a timer.
  """
  @spec release_fenced_writer(Path.t(), checkpoint(), (checkpoint() -> :ok | error())) ::
          :ok | error()
  def release_fenced_writer(directory, checkpoint, confirm) when is_function(confirm, 1),
    do: Store.unlock(directory, checkpoint, confirm)

  @doc """
  Start closed. Trusted local callbacks only. The required directory lives
  outside the application bundle. authorize/1 must check current admission on
  each call. verify/2 authenticates and audits proof for the original attempt.
  Both default to deny. publish/1 can require a separate durable checkpoint
  acknowledgement before a transition succeeds. Callbacks must be bounded.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @spec checkpoint(GenServer.server()) :: {:ok, checkpoint()} | error()
  def checkpoint(server), do: call(server, :checkpoint)

  @doc "List the original v2 queries for outstanding physical custody."
  @spec holds(GenServer.server()) :: [map()] | error()
  def holds(server), do: call(server, :holds)

  @spec activate(GenServer.server(), map(), pos_integer(), checkpoint()) :: :ok | error()
  def activate(server, identity, epoch, checkpoint),
    do: call(server, {:activate, identity, epoch, checkpoint})

  @doc "Close admission. A bounded drain or cancel request cannot release custody."
  @spec withdraw(GenServer.server(), :drain | :cancel) :: :ok | error()
  def withdraw(server, mode), do: call(server, {:withdraw, mode})

  @spec admit(GenServer.server(), map()) :: {:ok, ticket()} | error()
  def admit(server, assignment), do: call(server, {:admit, assignment})

  @doc "Return a bound no-start refusal only while this ticket is still pending."
  @spec refuse(ticket(), atom()) :: receipt()
  def refuse(%{journal: server} = ticket, reason), do: call(server, {:refuse, ticket, reason})

  @doc """
  Start a temporary execution child, independent of the caller. The callback
  must use the supplied handle for every progress event and confirmed outcome.
  An uncertain launch result may already have executed. Query it, never retry.
  """
  @spec launch(ticket(), (handle() -> term())) :: {:ok, pid()} | error()
  def launch(%{journal: server, token: token} = ticket, fun) when is_function(fun, 1) do
    with {:ok, pid} <- call(server, {:prepare, ticket}),
         do: Execution.launch(pid, token, fun)
  end

  @spec event(handle(), :accepted | :partial | :complete | :disconnected | :uncertain) ::
          receipt()
  def event(%{journal: server, token: token}, event), do: call(server, {:event, token, event})

  @doc "Only the original execution child may attest proven physical termination."
  @spec finish(handle(), :completed | :cancelled) :: receipt()
  def finish(%{journal: server, token: token}, result), do: call(server, {:finish, token, result})

  @spec reconcile(GenServer.server(), :status | :cancel, map()) :: receipt()
  def reconcile(server, operation, query), do: call(server, {:reconcile, operation, query})

  @doc "Reconcile a lost owner using an independently checked, audited evidence reference."
  @spec verify(GenServer.server(), map(), binary()) :: receipt()
  def verify(server, query, reference), do: call(server, {:verify, query, reference})

  @spec sweep(GenServer.server()) :: {:ok, non_neg_integer()} | error()
  def sweep(server), do: call(server, :sweep)

  defp call(server, message) do
    GenServer.call(server, message)
  catch
    :exit, _ -> {:error, :uncertain}
  end

  @impl true
  def init(opts) do
    Process.flag(:sensitive, true)
    observe = Keyword.get(opts, :observe, fn _, _ -> :ok end)
    publish = Keyword.get(opts, :publish, fn _ -> :ok end)
    clock = Keyword.get(opts, :clock, &clock/0)
    authorize = Keyword.get(opts, :authorize, fn _ -> {:error, :not_authorized} end)
    verify = Keyword.get(opts, :verify, fn _, _ -> {:error, :not_authorized} end)
    limit = Keyword.get(opts, :limit, 2_048)
    drain_ms = Keyword.get(opts, :drain_ms, 5_000)

    with true <- limit in 1..4_095 and drain_ms in 1..30_000 and is_function(clock, 0),
         true <- is_function(observe, 2) and is_function(publish, 1),
         true <- is_function(authorize, 1) and is_function(verify, 2),
         {:ok, store, ledger} <- Store.open(opts[:directory], observe, publish),
         {:ok, supervisor} <- Task.Supervisor.start_link(max_children: 8) do
      {_wall, monotonic} = clock.()
      Process.send_after(self(), :sweep, @sweep_interval)

      {:ok,
       %{
         store: store,
         ledger: ledger,
         supervisor: supervisor,
         authorize: authorize,
         verify: verify,
         clock: clock,
         limit: limit,
         drain_ms: drain_ms,
         active: nil,
         owner: nil,
         failed: false,
         recovered_fence: ledger["fence"],
         opened_at: monotonic,
         resolved: %{}
       }}
    else
      {:error, reason} -> {:stop, reason}
      false -> {:stop, :invalid_options}
    end
  end

  @impl true
  def terminate(_reason, state) do
    Store.release(state.store)
  end

  @impl true
  def handle_call(_message, _from, %{failed: true} = state),
    do: {:reply, {:error, :recovery_required}, state}

  def handle_call(message, {caller, _}, state) do
    if Store.current?(state.store) do
      {reply, next} = dispatch(message, caller, state)
      {:reply, reply, next}
    else
      {:reply, {:error, :recovery_required}, quarantine(state)}
    end
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _, _}, %{store: %{monitor: ref}} = state),
    do: {:stop, :writer_lost, state}

  def handle_info({:DOWN, ref, :process, _, _}, %{owner: %{monitor: ref} = owner} = state) do
    row = state.ledger["entries"][owner.id]
    {_result, state} = record(state, owner.id, Ledger.uncertain(row), :owner_lost)
    {:noreply, clear_owner(state)}
  end

  def handle_info({:deadline, token}, %{owner: %{token: token} = owner} = state) do
    row = state.ledger["entries"][owner.id]

    {_, state} =
      if row["phase"] == "pending",
        do: refuse_pending(state, owner.id, row, :deadline),
        else: cancel(state, owner.id, row)

    {:noreply, state}
  end

  def handle_info(:sweep, state) do
    Process.send_after(self(), :sweep, @sweep_interval)
    {_result, state} = prune(state)
    {:noreply, state}
  end

  def handle_info(_message, state), do: {:noreply, state}

  defp dispatch(:checkpoint, _, state), do: {{:ok, state.store.checkpoint}, state}
  defp dispatch(:holds, _, state), do: {Ledger.holds(state.ledger), state}
  defp dispatch(:sweep, _, state), do: prune(state)

  defp dispatch({:activate, identity, epoch, checkpoint}, _, state) do
    with true <- state.store.checkpoint === checkpoint,
         {:ok, ledger} <- Ledger.fence(state.ledger, identity, epoch) do
      if state.recovered_fence == ledger["fence"] do
        {{:error, :stale_authority}, %{state | active: nil}}
      else
        change(state, ledger, :activate, fn next ->
          {:ok, %{next | active: {identity, epoch}, recovered_fence: nil}}
        end)
      end
    else
      false -> {{:error, :checkpoint_mismatch}, %{state | active: nil}}
      error -> {error, %{state | active: nil}}
    end
  end

  defp dispatch({:withdraw, mode}, _, state) when mode in [:cancel, :drain],
    do: withdraw_owner(%{state | active: nil}, mode)

  defp dispatch({:admit, assignment}, _, state), do: reserve(state, assignment)

  defp dispatch({:refuse, ticket, reason}, _, %{owner: %{ticket: ticket} = owner} = state) do
    refuse_pending(state, owner.id, state.ledger["entries"][owner.id], reason)
  end

  defp dispatch({:prepare, ticket}, _, %{owner: %{ticket: ticket, pid: nil} = owner} = state) do
    case Execution.start(state.supervisor, owner.token) do
      {:ok, pid} ->
        owner = %{owner | pid: pid, monitor: Process.monitor(pid)}
        {{:ok, pid}, %{state | owner: owner}}

      _ ->
        {{:error, :execution_unavailable}, state}
    end
  end

  defp dispatch({:claim, token}, pid, %{owner: %{token: token, pid: pid} = owner} = state),
    do: claim(state, owner)

  defp dispatch({kind, token, value}, pid, %{owner: %{token: token, pid: pid} = owner} = state)
       when kind in [:event, :finish] do
    row = state.ledger["entries"][owner.id]

    transition =
      if kind == :finish,
        do: Ledger.finish(row, value, wall(state)),
        else: Ledger.progress(row, value)

    case transition do
      {:ok, next} -> record(state, owner.id, next, kind)
      error -> {error, state}
    end
  end

  defp dispatch({:reconcile, operation, query}, _, state) when operation in [:status, :cancel],
    do: reconcile_attempt(state, operation, query)

  defp dispatch({:verify, query, reference}, _, state)
       when is_binary(reference) and byte_size(reference) in 1..128,
       do: verify_attempt(state, query, reference)

  defp dispatch(_, _, state), do: {{:error, :stale_handle}, state}

  defp reserve(state, assignment) do
    with {:ok, digest} <- Wire.digest(assignment),
         :ok <- current_assignment(state, assignment),
         {:ok, row} <- Ledger.pending(state.ledger, assignment, digest, state.limit) do
      id = assignment["attempt_id"]
      {now, monotonic} = state.clock.()
      remaining = assignment["deadline_ms"] - now

      cond do
        remaining not in 1..300_000 ->
          # An expired record may already have been retained and swept. Do
          # not manufacture a no-start proof for an unknown old attempt.
          {{:error, :deadline}, state}

        Ledger.holds(state.ledger) != [] ->
          refuse_admission(state, id, row, :capacity)

        true ->
          case permitted(state, assignment) do
            :ok -> grant_ticket(state, assignment, row, monotonic + remaining)
            {:error, reason} -> refuse_admission(state, id, row, reason)
          end
      end
    else
      error -> {error, state}
    end
  end

  defp current_assignment(%{active: nil}, _assignment), do: {:error, :closed}

  defp current_assignment(%{active: {identity, epoch}}, assignment) do
    if assignment["identity"] === identity and assignment["owner_epoch"] === epoch,
      do: :ok,
      else: {:error, :stale_authority}
  end

  defp permitted(state, assignment) do
    case state.authorize.(assignment) do
      :ok ->
        :ok

      {:error, reason} when reason in [:unavailable, :unsupported, :capacity, :deadline] ->
        {:error, reason}

      _ ->
        {:error, :not_authorized}
    end
  catch
    _, _ -> {:error, :not_authorized}
  end

  defp grant_ticket(state, assignment, row, deadline) do
    id = assignment["attempt_id"]
    ledger = Ledger.put(state.ledger, id, row)

    change(state, ledger, :pending, fn next ->
      token = make_ref()
      ticket = %{journal: self(), token: token, assignment: assignment}
      remaining = max(0, deadline - monotonic(next))
      timer = Process.send_after(self(), {:deadline, token}, remaining)

      owner = %{
        id: id,
        token: token,
        ticket: ticket,
        deadline: deadline,
        timer: timer,
        pid: nil,
        monitor: nil
      }

      {{:ok, ticket}, %{next | owner: owner}}
    end)
  end

  defp refuse_admission(state, id, row, reason) do
    case refuse_pending(state, id, row, reason) do
      {{:ok, _outcome}, next} -> {{:error, reason}, next}
      error -> error
    end
  end

  defp refuse_pending(state, id, row, reason) do
    case Ledger.refuse(row, reason, wall(state)) do
      {:ok, refused} -> record(state, id, refused, :refuse)
      error -> {error, state}
    end
  end

  defp claim(state, owner) do
    row = state.ledger["entries"][owner.id]

    cond do
      row["phase"] != "pending" ->
        {{:error, :stale_handle}, state}

      row["reason"] == "cancel_requested" ->
        {{:error, :cancel_requested}, state}

      true ->
        case recheck(state, owner) do
          :ok ->
            ledger = Ledger.put(state.ledger, owner.id, Ledger.submit(row))

            change(state, ledger, :handoff, fn next ->
              # The filesystem or checkpoint sink may have stalled. This task
              # is still waiting for a grant and cannot yet have submitted.
              case recheck(next, owner) do
                :ok -> {:ok, next}
                {:error, reason} -> refuse_admission(next, owner.id, row, reason)
              end
            end)

          {:error, reason} ->
            refuse_admission(state, owner.id, row, reason)
        end
    end
  end

  defp recheck(state, owner) do
    assignment = owner.ticket.assignment
    {now, monotonic} = state.clock.()

    cond do
      current_assignment(state, assignment) != :ok -> {:error, :not_authorized}
      state.ledger["blocked"] or length(Ledger.holds(state.ledger)) != 1 -> {:error, :capacity}
      (assignment["deadline_ms"] - now) not in 1..300_000 -> {:error, :deadline}
      monotonic >= owner.deadline -> {:error, :deadline}
      true -> permitted(state, assignment)
    end
  end

  defp withdraw_owner(%{owner: nil} = state, _mode), do: {:ok, state}

  defp withdraw_owner(%{owner: owner} = state, mode) do
    row = state.ledger["entries"][owner.id]

    result =
      cond do
        row["phase"] == "pending" ->
          refuse_pending(state, owner.id, row, :not_authorized)

        mode == :cancel ->
          cancel(state, owner.id, row)

        true ->
          Process.send_after(self(), {:deadline, owner.token}, state.drain_ms)
          {{:ok, :draining}, state}
      end

    case result do
      {{:ok, _}, next} -> {:ok, next}
      error -> error
    end
  end

  defp reconcile_attempt(state, operation, query) do
    case Ledger.fetch(state.ledger, query) do
      :missing ->
        {ledger, row} = Ledger.missing(state.ledger, query)

        change(state, ledger, :missing, fn next ->
          {{:ok, Ledger.outcome(query["attempt_id"], row)}, next}
        end)

      {:ok, row} ->
        id = query["attempt_id"]
        row = if match?(%{id: ^id}, state.owner), do: row, else: Ledger.uncertain(row)

        if operation == :cancel,
          do: cancel(state, id, row),
          else: {{:ok, Ledger.outcome(id, row)}, state}

      error ->
        {error, state}
    end
  end

  defp cancel(state, id, row) do
    requested = Ledger.request_cancel(row)
    result = record(state, id, requested, :cancel)

    if requested != row and match?({{:ok, _}, _}, result) do
      signal_cancel(state.owner, id)
    end

    result
  end

  defp signal_cancel(%{pid: pid, id: id}, id) when is_pid(pid),
    do: send(pid, {:ixway_cancel, id})

  defp signal_cancel(_, _), do: :ok

  defp verify_attempt(state, query, reference) do
    with {:ok, row} <- Ledger.fetch(state.ledger, query) do
      id = query["attempt_id"]

      cond do
        not Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._:-]*\z/, reference) ->
          {{:error, :invalid_reference}, state}

        match?(%{id: ^id}, state.owner) ->
          {{:error, :live_owner}, state}

        Ledger.terminal?(row) and row["proof"] == Ledger.hash(reference) ->
          {{:ok, Ledger.outcome(id, row)}, state}

        Ledger.terminal?(row) ->
          {{:error, :terminal_conflict}, state}

        true ->
          with {:ok, verdict} <- verified(state, query, reference),
               {:ok, resolved} <- Ledger.verify(row, verdict, reference, wall(state)) do
            record(state, id, resolved, :verify)
          else
            error -> {error, state}
          end
      end
    else
      :missing -> {{:error, :missing_record}, state}
      error -> {error, state}
    end
  end

  defp verified(state, query, reference) do
    case state.verify.(query, reference) do
      {:ok, result} when result in [:completed, :cancelled, :not_started] -> {:ok, result}
      _ -> {:error, :verification_required}
    end
  catch
    _, _ -> {:error, :verification_required}
  end

  defp record(state, id, row, operation) do
    ledger = Ledger.put(state.ledger, id, row)

    change(state, ledger, operation, fn next ->
      next =
        if Ledger.terminal?(row) do
          next = if match?(%{id: ^id}, next.owner), do: clear_owner(next), else: next

          if Map.has_key?(next.resolved, id),
            do: next,
            else: %{next | resolved: Map.put(next.resolved, id, monotonic(next))}
        else
          next
        end

      {{:ok, Ledger.outcome(id, row)}, next}
    end)
  end

  defp clear_owner(%{owner: nil} = state), do: state

  defp clear_owner(%{owner: owner} = state) do
    if owner.monitor, do: Process.demonitor(owner.monitor, [:flush])
    Process.cancel_timer(owner.timer)
    %{state | owner: nil}
  end

  defp prune(state) do
    {wall, monotonic} = state.clock.()

    expired =
      state.ledger["entries"]
      |> Stream.filter(fn {id, row} ->
        Ledger.terminal?(row) and wall - row["resolved"] >= @retention and
          monotonic - Map.get(state.resolved, id, state.opened_at) >= @retention
      end)
      |> Stream.map(&elem(&1, 0))
      |> Enum.take(256)

    ledger = Map.update!(state.ledger, "entries", &Map.drop(&1, expired))

    change(state, ledger, :sweep, fn next ->
      {{:ok, length(expired)}, %{next | resolved: Map.drop(next.resolved, expired)}}
    end)
  end

  defp change(%{failed: true} = state, _, _, _), do: {{:error, :recovery_required}, state}

  defp change(state, ledger, operation, committed) do
    if ledger == state.ledger do
      committed.(state)
    else
      next = Ledger.next(ledger)

      case Store.save(state.store, next, operation) do
        {:ok, store} -> committed.(%{state | ledger: next, store: store})
        _ -> {{:error, :recovery_required}, quarantine(state)}
      end
    end
  end

  defp quarantine(state) do
    if state.owner && state.ledger["entries"][state.owner.id]["reason"] != "cancel_requested",
      do: signal_cancel(state.owner, state.owner.id)

    %{state | active: nil, failed: true}
  end

  defp clock, do: {System.system_time(:millisecond), System.monotonic_time(:millisecond)}
  defp wall(state), do: elem(state.clock.(), 0)
  defp monotonic(state), do: elem(state.clock.(), 1)
end
