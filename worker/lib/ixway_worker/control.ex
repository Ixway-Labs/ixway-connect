defmodule IxwayWorker.Control do
  @moduledoc """
  Private control endpoint for the optional child launched by the device
  app. It uses only inherited anonymous stdin and stdout pipes. No shell,
  listener, distributed Erlang, config commands or file paths.

  Keep a separate, stable owner while the reader monitors parent loss,
  including during slow calls. Admission depends on that owner's liveness.
  Never infer release of a physical reservation on shutdown.
  """
  alias IxwayWorker.Control.{Frame, Session}

  @doc "Release entry point for the fixed --control launcher option."
  @spec run() :: :ok
  def run do
    Process.flag(:trap_exit, true)
    :ok = :logger.set_primary_config(:level, :none)
    false = Node.alive?()
    :nocookie = Node.get_cookie()
    port = Port.open({:fd, 0, 1}, [:binary, :eof])
    reader = self()
    owner = spawn_link(fn -> serve(reader, Session.new()) end)
    code = read(port, owner, <<>>, nil)
    retire(owner)
    System.stop(code)
  catch
    _, _ -> System.stop(74)
  end

  defp read(port, owner, input, until) do
    if until == nil or mono() < until do
      receive do
        {^port, {:data, data}} when byte_size(input) + byte_size(data) <= 65_540 ->
          buffer = input <> data

          case Frame.take(buffer) do
            :more -> read(port, owner, buffer, until || mono() + 5000)
            :error -> 74
            {:ok, request} -> forward(port, owner, request)
          end

        {^port, :eof} when input == "" ->
          0

        _ ->
          74
      after
        500 -> read(port, owner, input, until)
      end
    else
      74
    end
  end

  defp forward(port, owner, %{"id" => id, "op" => op, "body" => body}) do
    ref = make_ref()
    send(owner, {self(), ref, op, body})

    receive do
      {^owner, ^ref, {:ok, result}} ->
        if write(port, id, true, result), do: read(port, owner, <<>>, nil), else: 74

      {^owner, ^ref, :stop} ->
        if write(port, id, true, %{}), do: 0, else: 74

      {^owner, ^ref, :error} ->
        write(port, id, false, %{})
        74

      # EOF, partial withdrawal, a pipelined frame or a dead owner.
      _ ->
        74
    after
      90_000 -> 74
    end
  end

  defp serve(reader, state) do
    receive do
      {^reader, ref, op, body} ->
        case Session.handle(state, op, body) do
          {:ok, result, next} ->
            send(reader, {self(), ref, {:ok, result}})
            serve(reader, next)

          outcome ->
            Session.close(state)
            send(reader, {self(), ref, outcome})
        end
    after
      500 ->
        if Session.open?(state), do: serve(reader, state), else: Session.close(state)
    end
  end

  defp write(port, id, success, body) do
    Port.command(port, Frame.reply(id, success, body), [:nosuspend])
  catch
    _, _ -> false
  end

  defp retire(owner) do
    monitor = Process.monitor(owner)
    Process.exit(owner, :kill)

    receive do
      {:DOWN, ^monitor, :process, ^owner, _} -> :ok
    after
      1000 -> :ok
    end
  end

  defp mono, do: System.monotonic_time(:millisecond)
end
