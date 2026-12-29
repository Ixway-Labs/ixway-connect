defmodule IxwayWorker.Control.Identity do
  @moduledoc false

  # This worker can commission a key. It cannot dial, load an engine or
  # accept assignments. No key or path is read from an existing runtime.
  alias IxwayWorker.Channel

  def start(channel), do: Channel.start_link(Keyword.put(channel, :current?, fn _ -> false end))
  defdelegate public_key(handle), to: Channel
  defdelegate certification(handle, token, digest), to: Channel
  defdelegate install(handle, der), to: Channel
  def accept(pid, _receipt), do: if(Process.alive?(pid), do: :ok, else: {:error, :closed})
  def current?(pid, _receipt), do: Process.alive?(pid)

  def operation(_pid, op, body) when op in ["pause", "drain"] and map_size(body) == 0,
    do: {:ok, %{}}

  def operation(_, _, _), do: {:error, :disabled}
  def stop(pid), do: Channel.close(pid)
end
