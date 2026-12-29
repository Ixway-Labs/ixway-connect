defmodule IxwayWorker.Application do
  @moduledoc """
  Independent supervision root for optional device work.

  Distribution is deliberately absent. Starting the runtime opens no channel
  and supplies no authority to admit jobs. The local coordinator must establish
  pairing, eligibility and any outstanding holds before opening admission.
  """
  use Application

  @impl true
  def start(_type, _args) do
    if Node.alive?() or Node.get_cookie() != :nocookie do
      {:error, :distribution_forbidden}
    else
      DynamicSupervisor.start_link(
        strategy: :one_for_one,
        max_children: 1,
        name: IxwayWorker.Supervisor
      )
    end
  end

  @doc "Exercise the packaged crypto NIF and stream module without opening a socket."
  @spec check() :: :ok
  def check do
    false = Node.alive?()
    :nocookie = Node.get_cookie()
    true = Code.ensure_loaded?(Tether.Stream)
    {:ok, 42} = Code.string_to_quoted("42")
    32 = byte_size(:crypto.hash(:sha256, "ixway-worker"))
    IO.puts("worker runtime ready, distribution disabled")
    :ok
  end
end
