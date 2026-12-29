defmodule IxwayWorker.MixProject do
  use Mix.Project

  @version File.read!(Path.expand("../VERSION", __DIR__)) |> String.trim()

  def project do
    [
      app: :ixway_worker,
      version: @version,
      elixir: "~> 1.20",
      start_permanent: Mix.env() == :prod,
      deps: [
        {:tether, github: "loopyard/tether", ref: "ce6148566fb55f2ea044ab97eb9e588b6dcf048e"}
      ],
      releases: [
        ixway_worker: [
          include_erts: true,
          include_executables_for: [:unix],
          runtime_config_path: false,
          strip_beams: true
        ]
      ]
    ]
  end

  def application do
    [mod: {IxwayWorker.Application, []}, extra_applications: [:logger, :crypto, :ssl]]
  end
end
