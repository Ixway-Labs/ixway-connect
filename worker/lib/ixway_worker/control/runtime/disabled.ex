defmodule IxwayWorker.Control.Runtime.Disabled do
  @moduledoc false
  @behaviour IxwayWorker.Control.Runtime.Host

  @impl true
  def provision, do: {:error, :disabled}

  @impl true
  def review(_, _, _), do: {:error, :disabled}

  @impl true
  def custody?(_, _, _, _, _), do: false
end
