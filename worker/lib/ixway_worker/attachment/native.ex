defmodule IxwayWorker.Attachment.Native do
  @moduledoc false

  alias IxwayWorker.Attachment.Files

  def start(cfg) do
    with :ok <- Files.helper(cfg),
         p when is_port(p) <- open(cfg) do
      accept(p)
    else
      _ -> {:error, :child_unavailable}
    end
  rescue
    _ -> {:error, :child_unavailable}
  end

  defp accept(p) do
    with {:ok, "READY " <> uuid} <- reply(p, 40_000),
         true <-
           Regex.match?(
             ~r/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/,
             uuid
           ) do
      {:ok, p, uuid}
    else
      _ ->
        close(p)
        {:error, :child_unavailable}
    end
  end

  defp open(cfg) do
    env = Enum.map(System.get_env(), fn {k, _} -> {String.to_charlist(k), false} end)
    args = [cfg.directory, Path.join(cfg.directory, "models"), Integer.to_string(cfg.port)]

    Port.open({:spawn_executable, String.to_charlist(cfg.helper)}, [
      :binary,
      :exit_status,
      :use_stdio,
      line: 96,
      args: Enum.map(args, &String.to_charlist/1),
      env: env
    ])
  end

  def current?(p), do: ask(p, "CURRENT", 600) == {:ok, "OK"}

  def socket(p, peer) when peer in 1..65_535 do
    if ask(p, "SOCKET #{peer}", 600) == {:ok, "OK"}, do: :ok, else: {:error, :wrong_process}
  end

  def stop(p), do: ask(p, "STOP", 4_000) == {:ok, "STOPPED"}

  def close(p) do
    Port.close(p)
  rescue
    _ -> :ok
  end

  defp ask(p, line, timeout) do
    if Port.command(p, line <> "\n"), do: reply(p, timeout), else: :error
  rescue
    _ -> :error
  end

  defp reply(p, timeout) do
    receive do
      {^p, {:data, {:eol, reply}}} ->
        {:ok, reply}

      {^p, _} ->
        close(p)
        :error
    after
      timeout ->
        close(p)
        :error
    end
  end
end
