defmodule IxwayWorker.Bridge.Pipe do
  @moduledoc false

  alias IxwayWorker.Bridge

  # Only the stream owner may touch Transport. Allow just one action in
  # flight from the independently supervised execution child. An owner
  # crash or failed acknowledgement never restarts the child or its work.
  def forward(handle, pid, ref, exchange, transport) do
    monitor = Process.monitor(pid)

    try do
      loop(handle, pid, ref, monitor, exchange, transport)
    after
      Process.demonitor(monitor, [:flush])
    end
  end

  defp loop(handle, pid, ref, monitor, exchange, transport) do
    receive do
      {^ref, ^pid, action} ->
        status =
          if Bridge.remaining(handle) > 0 do
            case action do
              {:status, code, type} ->
                transport.status(exchange, code, [{"content-type", type}])

              {:data, bytes} ->
                transport.write(exchange, bytes)

              {:finish, outcome} ->
                transport.finish(exchange, outcome)
            end
          end

        send(pid, {ref, status})

        cond do
          status != :ok -> transport.reset(exchange)
          match?({:finish, _}, action) -> :ok
          true -> loop(handle, pid, ref, monitor, exchange, transport)
        end

      {:DOWN, ^monitor, :process, ^pid, _} ->
        transport.reset(exchange)
    after
      max(0, Bridge.remaining(handle)) -> transport.reset(exchange)
    end
  end

  def watch(handle, owner, ref) do
    %{
      handle: handle,
      attempt: handle.ticket.assignment["attempt_id"],
      owner: owner,
      ref: ref,
      client: Process.monitor(owner),
      journal: Process.monitor(handle.ticket.journal)
    }
  end

  def check(%{attempt: id, client: client, journal: journal} = pipe) do
    receive do
      {:ixway_cancel, ^id} -> throw(:cancel_requested)
      {:DOWN, ^client, :process, _, _} -> throw(:disconnected)
      {:DOWN, ^journal, :process, _, _} -> throw(:unavailable)
    after
      0 ->
        case Bridge.remaining(pipe.handle) do
          ms when ms > 0 -> ms
          _ -> throw(:deadline)
        end
    end
  end

  def deliver(%{ref: ref, attempt: id, client: client, journal: journal} = pipe, action) do
    timeout = check(pipe)
    send(pipe.owner, {ref, self(), action})

    receive do
      {^ref, :ok} -> :ok
      {^ref, _} -> throw(:disconnected)
      {:ixway_cancel, ^id} -> throw(:cancel_requested)
      {:DOWN, ^client, :process, _, _} -> throw(:disconnected)
      {:DOWN, ^journal, :process, _, _} -> throw(:unavailable)
    after
      timeout -> throw(:deadline)
    end
  end
end
