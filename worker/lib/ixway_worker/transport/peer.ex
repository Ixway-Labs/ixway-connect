defmodule IxwayWorker.Transport.Peer do
  @moduledoc false
  @behaviour Tether.Handler

  alias IxwayWorker.Transport.{Exchange, Wire}

  defp local(worker, request) do
    GenServer.call(worker, request, 1000)
  catch
    :exit, _ -> :error
  end

  @impl true
  def handle_call({operation, query}, %{version: 2, pid: pid, assigns: %{role: "control"} = link})
      when operation in ["status", "cancel"] do
    action = if operation == "cancel", do: :cancel, else: :status

    with :ok <- Wire.validate(:status_query, query),
         {:ok, ^pid, generation, _} <- local(link.owner, {:link, "control"}),
         {:ok, reply} <- link.cfg.reconcile.(action, query),
         :ok <- Wire.validate(:outcome, reply),
         true <- Map.take(reply, Map.keys(query)) == query,
         {:ok, ^pid, ^generation, _} <- local(link.owner, {:link, "control"}) do
      reply
    else
      _ -> "unavailable"
    end
  end

  def handle_call(_, _), do: "unavailable"

  @impl true
  def handle_stream({"turn", assignment}, %{version: 2, pid: pid, assigns: %{role: "data"} = link}) do
    with :ok <- Wire.validate(:assignment, assignment),
         true <- Wire.current?(assignment["identity"], link.cfg.receipt),
         {:ok, ^pid, generation, _} <- local(link.owner, :admission),
         ms when ms in 1..300_000 <- assignment["deadline_ms"] - now(),
         deadline = mono() + ms,
         {:ok, handle} <- link.cfg.admit.(assignment) do
      active = fn -> match?({:ok, ^pid, ^generation, _}, local(link.owner, {:link, "data"})) end

      {:accept,
       fn stream ->
         Exchange.serve(stream, assignment, deadline, active, &link.cfg.serve.(handle, &1))
       end}
    else
      _ -> {:refuse, "unavailable"}
    end
  end

  def handle_stream(_, _), do: {:refuse, "unsupported"}

  defp now, do: System.system_time(:millisecond)
  defp mono, do: System.monotonic_time(:millisecond)
end
