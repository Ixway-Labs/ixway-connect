defmodule IxwayWorker.Journal.Execution do
  @moduledoc false

  # No payload or callback enters the journal or supervisor's start arguments.
  # The execution child receives the callback directly, then claims the one
  # live token from the journal before touching the engine.
  def start(supervisor, token) do
    journal = self()

    Task.Supervisor.start_child(
      supervisor,
      fn ->
        Process.flag(:sensitive, true)

        receive do
          {:execute, ^token, caller, reply, fun} ->
            claim(journal, token, caller, reply, fun)
        after
          5_000 -> :ok
        end
      end,
      restart: :temporary
    )
  end

  def launch(pid, token, fun) do
    ref = Process.monitor(pid)

    try do
      send(pid, {:execute, token, self(), ref, fun})

      receive do
        {^ref, :ok} -> {:ok, pid}
        {^ref, error} -> error
        {:DOWN, ^ref, :process, ^pid, _reason} -> {:error, :uncertain}
      after
        5_000 -> {:error, :uncertain}
      end
    after
      Process.demonitor(ref, [:flush])
    end
  end

  defp claim(journal, token, caller, reply, fun) do
    case GenServer.call(journal, {:claim, token}) do
      :ok ->
        send(caller, {reply, :ok})
        fun.(%{journal: journal, token: token})

      error ->
        send(caller, {reply, error})
    end
  catch
    # A task failure is observed by monitor. Never log callback arguments,
    # provider exceptions or request data and never restart this execution.
    _, _ -> :ok
  end
end
