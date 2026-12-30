defmodule IxwayWorker.Control.Runtime.Release do
  @moduledoc """
  Build-time composition for this worker release.

  A reviewed build may replace the nil literal below with a single local
  module implementing Runtime.Source. Keep this choice in signed source.
  Never resolve it from application settings, environment or the control pipe.
  """
  @spec source() :: module() | nil
  def source, do: nil
end
