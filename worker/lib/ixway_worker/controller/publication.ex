defmodule IxwayWorker.Controller.Publication do
  @moduledoc false

  alias IxwayWorker.{Channel, Journal, Recovery, Transport.Wire}
  alias IxwayWorker.Controller.Admission

  def report(state, report, mode, revision) do
    with :ok <- Wire.validate(:availability, report),
         true <- report["identity"] === state.identity,
         true <- Admission.valid?(state.worker, revision) do
      if report["available"] do
        # Never advertise a lifetime beyond the local recovery window.
        report = Map.update!(report, "valid_for_ms", &min(&1, 5_000))
        publish(state, report, mode, revision)
      else
        deny(state, report)
      end
    else
      _ ->
        if Admission.valid?(state.worker, revision), do: unavailable(state)
        {:error, :invalid_report}
    end
  catch
    _, _ -> unavailable(state, revision)
  end

  # A denial is local first. Acknowledgement of a negative report is not
  # an availability grant, even when the gateway accepts it for status.
  defp deny(state, report) do
    with {:error, reason} <- Recovery.sample(state.gate, report),
         true <- Atom.to_string(reason) == report["reason"],
         {:ok, link} <- Channel.link(state.channel) do
      Channel.report(link, report)
    else
      _ -> {:error, :withdrawn}
    end
  end

  defp publish(%{status_only: true}, _, _, _), do: {:error, :status_only}

  defp publish(state, report, mode, rev) do
    with :ok <- refreshable(state, mode),
         true <- Admission.resident?(state.runtime, state.identity),
         {:ok, link} <- Channel.link(state.channel),
         true <- Admission.valid?(state.worker, rev),
         :ok <- open(state, link, report, mode, rev) do
      with true <- Admission.valid?(state.worker, rev),
           :ok <- Channel.report(link, report),
           {:ok, ^link} <- Channel.link(state.channel),
           %{fresh?: true} <- Recovery.status(state.gate),
           true <- Admission.valid?(state.worker, rev) do
        :ets.insert(state.worker.table, {:pair, link, rev})
        :ok
      else
        _ -> unavailable(state, rev)
      end
    else
      false -> unavailable(state, rev)
      {:error, :unavailable} -> unavailable(state, rev)
      error -> error
    end
  end

  # Check before the probe too. A delayed sample after a negative report or
  # withdrawal must not change a drain to a cancellation on probe failure.
  defp refreshable(state, :sample) do
    if Recovery.status(state.gate).fresh?, do: :ok, else: {:error, :resume_required}
  end

  defp refreshable(_, _), do: :ok

  defp open(state, link, report, :sample, rev) do
    case :ets.lookup(state.worker.table, :pair) do
      [{:pair, ^link, ^rev}] -> Recovery.sample(state.gate, report)
      [{:pair, _, ^rev}] -> unavailable(state)
      # A delayed refresh after a pause must not turn a drain into a cancel.
      _ -> {:error, :resume_required}
    end
  end

  defp open(state, _, report, mode, _) when mode in [:manual, :automatic] do
    with %{fresh?: false} <- Recovery.status(state.gate),
         {:ok, head} <- Admission.check_head(state.journal, state.cfg) do
      :ets.delete(state.worker.table, :pair)
      Recovery.resume(state.gate, state.journal, head, report, mode)
    else
      %{fresh?: true} -> {:error, :already_open}
      error -> error
    end
  end

  defp unavailable(state) do
    :ets.delete(state.worker.table, :pair)
    Admission.withdraw(state.worker, :missing_signal)
    {:error, :unavailable}
  end

  # A pause or drain can invalidate the report during a loopback probe.
  # Never let that delayed result reopen the gate or turn a drain into a cancel.
  defp unavailable(state, rev) do
    if Admission.valid?(state.worker, rev), do: unavailable(state), else: {:error, :withdrawn}
  end

  def status(state) do
    initial = if state.gate, do: Recovery.status(state.gate), else: %{}
    resident = initial[:fresh?] == true and Admission.resident?(state.runtime, state.identity)
    current = if initial[:fresh?] == true, do: Recovery.status(state.gate), else: initial
    link = if state.gate, do: Channel.link(state.channel)
    connected = match?({:ok, _}, link)
    holds = Journal.holds(state.journal)
    held = holds != []
    fresh = resident and current[:fresh?] == true and published?(state.worker, link)
    if current[:fresh?] == true and not fresh, do: invalidate_pair(state)

    {reason, step} =
      cond do
        state.retired -> {state.retired, :reenroll}
        is_tuple(holds) -> {:blocked, :check_journal}
        held -> {:held, :reconcile_attempt}
        is_nil(state.gate) -> {:paused, :configure}
        not connected -> {:offline, :check_connection}
        state.status_only -> {:paused, :reenroll}
        fresh -> {:idle, :ready}
        current[:fresh?] -> {:missing_signal, :manual_resume}
        true -> {current.reason, current.next_step}
      end

    {:ok,
     %{
       connected?: connected,
       available?: fresh and not held,
       fresh?: fresh,
       held?: held,
       status_only?: state.status_only,
       reason: reason,
       next_step: step
     }}
  end

  defp invalidate_pair(state) do
    case :ets.lookup(state.worker.table, :pair) do
      [{:pair, _, rev}] ->
        if Admission.valid?(state.worker, rev), do: unavailable(state)

      _ ->
        :ok
    end
  end

  defp published?(worker, {:ok, link}) do
    case :ets.lookup(worker.table, :pair) do
      [{:pair, ^link, rev}] -> Admission.valid?(worker, rev)
      _ -> false
    end
  end

  defp published?(_, _), do: false
end
