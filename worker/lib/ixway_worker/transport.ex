defmodule IxwayWorker.Transport do
  @moduledoc """
  Outbound-only, experimental control and data links for an enrolled device.

  Start this temporary child after local consent and enrollment. A new boot,
  key or session requires new options. The coordinator chooses a fixed trusted
  IP, server certificate name and leaf pin. The short-lived TLS identity is
  independent of the enrollment key. No distribution or remote invocation.

  The coordinator supplies four local callbacks. active?/0 checks current
  sharing consent and session eligibility. admit/1 validates the full v2
  assignment against current policy and durably claims an attempt before
  returning {:ok, local_handle}. serve/2 moves bytes using the handle and the
  opaque exchange. reconcile/2 receives :status or :cancel and a status_query.
  Engine ownership, holds and receipts must survive loss of every link and
  cancellation of a stream handler. Never run the engine in that handler.
  """

  use GenServer, restart: :temporary

  alias IxwayWorker.Transport.{Exchange, Wire}
  alias Tether.Authority

  @type failure :: {:error, :uncertain}
  @roles ~w(control data)
  @keys [
    :host,
    :port,
    :server,
    :server_sha256,
    :identity,
    :receipt,
    :active?,
    :admit,
    :serve,
    :reconcile
  ]

  @doc "Start both links using a verified enrollment. Never start a listener."
  @spec start_link(options :: keyword()) :: GenServer.on_start()
  def start_link(options), do: GenServer.start_link(__MODULE__, options)

  @doc "Check both authenticated links without disclosing peer IDs or keys."
  @spec ready?(worker :: pid()) :: boolean()
  def ready?(worker), do: local(worker, :ready) == true

  @doc "Submit the current device availability on the independent control lane."
  @spec report(worker :: pid(), report :: map()) :: :ok | failure()
  def report(worker, report) do
    with :ok <- Wire.validate(:availability, report),
         {:ok, peer, _, receipt} <- local(worker, {:link, "control"}),
         true <- Wire.current?(report["identity"], receipt),
         {:ok, "recorded"} <- Tether.call(peer, {"availability", report}, 3000) do
      :ok
    else
      _ -> {:error, :uncertain}
    end
  end

  @doc false
  @spec binding(worker :: pid()) :: {:ok, {binary(), binary()}} | :error
  def binding(worker) do
    case local(worker, :pair) do
      {:ok, _peer, pair, _receipt} -> {:ok, pair}
      _ -> :error
    end
  end

  @doc false
  @spec report(worker :: pid(), pair :: {binary(), binary()}, report :: map()) :: :ok | failure()
  def report(worker, pair, report) do
    with :ok <- Wire.validate(:availability, report),
         {:ok, peer, ^pair, receipt} <- local(worker, :pair),
         true <- Wire.current?(report["identity"], receipt),
         {:ok, "recorded"} <- Tether.call(peer, {"availability", pair, report}, 3000),
         {:ok, ^peer, ^pair, ^receipt} <- local(worker, :pair) do
      :ok
    else
      _ -> {:error, :uncertain}
    end
  end

  @doc "Read at most 16 KiB of the current request. Consume through EOF before responding."
  @spec read(exchange :: Exchange.t()) :: {:ok, binary()} | :eof | failure()
  def read(exchange), do: Exchange.call(exchange, :read)

  @doc "Write a single response status with exactly one supported content type."
  @spec status(exchange :: Exchange.t(), code :: integer(), headers :: list()) :: :ok | failure()
  def status(exchange, code, headers), do: Exchange.call(exchange, {:status, code, headers})

  @doc "Write a nonempty response chunk up to 16 KiB."
  @spec write(exchange :: Exchange.t(), bytes :: binary()) :: :ok | failure()
  def write(exchange, bytes), do: Exchange.call(exchange, {:write, bytes})

  @doc "Send the persisted journal outcome for this exact assignment."
  @spec finish(exchange :: Exchange.t(), outcome :: map()) :: :ok | failure()
  def finish(exchange, outcome), do: Exchange.call(exchange, {:finish, outcome})

  @doc "Stop byte delivery without releasing any execution hold."
  @spec reset(exchange :: Exchange.t()) :: :ok
  defdelegate reset(exchange), to: Exchange

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    config = Map.new(Keyword.take(opts, @keys))

    with true <- valid?(config),
         %{certificate: cert} = identity <- config.identity.(),
         true <- Authority.fingerprint(cert) == config.receipt["channel_sha256"],
         true <- Authority.for?(cert, :client),
         %DateTime{} = expiry <- Authority.expires(cert),
         true <- (DateTime.to_unix(expiry, :millisecond) - now()) in 1..86_400_000 do
      max_ms =
        min(config.receipt["expires_at_ms"], DateTime.to_unix(expiry, :millisecond)) - now()

      Process.send_after(self(), :check, min(1000, max(0, max_ms)))
      config = Map.put(config, :bound_only, Keyword.get(opts, :bound_only, false))
      links = Map.new(@roles, &connect(config, &1, identity))
      {:ok, %{config: config, links: links, deadline: mono() + max_ms}}
    else
      _ -> {:stop, :unavailable}
    end
  end

  defp valid?(config) when map_size(config) == length(@keys) do
    not Node.alive?() and Node.get_cookie() == :nocookie and
      :inet.is_ip_address(config.host) and config.port in 1..65_535 and
      is_binary(config.server) and byte_size(config.server) in 1..128 and
      is_binary(config.server_sha256) and Regex.match?(~r/\A[a-f0-9]{64}\z/, config.server_sha256) and
      Wire.validate(:receipt, config.receipt) == :ok and
      (config.receipt["expires_at_ms"] - now()) in 1..900_000 and
      is_function(config.identity, 0) and is_function(config.admit, 1) and
      is_function(config.serve, 2) and
      is_function(config.reconcile, 2) and is_function(config.active?, 0) and
      config.active?.() == true
  end

  defp valid?(_), do: false

  defp connect(cfg, role, identity) do
    {:ok, peer} =
      Tether.connect(
        host: cfg.host,
        port: cfg.port,
        protocol: "ixway.inference-device",
        versions: [2],
        transport: :tls,
        server: cfg.server,
        identity: fn -> identity end,
        authenticate: &authenticate(cfg, &1, &2),
        hello: %{"role" => role, "receipt" => cfg.receipt, "offer" => Wire.offer()},
        handler: __MODULE__.Peer,
        assigns: %{owner: self(), role: role, cfg: cfg},
        max_hello_bytes: 8192,
        max_frame_bytes: 65_536,
        max_streams: 2,
        stream_window_bytes: 65_536,
        max_stream_window_bytes: 65_536,
        max_streams_bytes: 131_072,
        max_calls: 4,
        max_waiting: 4,
        max_call_bytes: 65_536,
        max_casts: 1,
        max_cast_bytes: 65_536,
        max_send_queue_bytes: 131_072,
        call_handler_timeout: 3000,
        shutdown_grace_ms: 1000,
        backoff_ms: {250, 10_000}
      )

    {role, %{peer: peer, ref: Tether.watch(peer), generation: nil, token: nil}}
  end

  defp authenticate(cfg, %{"installation_id" => id, "offer" => offer} = hello, %{
         link: :tls,
         certificate: der
       })
       when map_size(hello) == 2 and is_binary(der) do
    if id == cfg.receipt["fence"]["installation_id"] and Wire.validate(:offer, offer) == :ok and
         Authority.fingerprint(der) == cfg.server_sha256 and cfg.active?.() == true,
       do: :ok,
       else: {:error, :refused}
  end

  defp authenticate(_, _, _), do: {:error, :refused}

  @impl true
  def handle_info({:tether, ref, status}, state) do
    case Enum.find(state.links, fn {_, link} -> link.ref == ref end) do
      {_, _} when status == :replaced ->
        {:stop, :normal, state}

      {role, link} ->
        updated =
          if status == :up and active?(state),
            do: register(link, state.config.bound_only),
            else: %{link | generation: nil, token: nil}

        {:noreply, put_in(state.links[role], updated)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:EXIT, _, _}, state), do: {:stop, :normal, state}

  def handle_info(:check, state) do
    if active?(state) do
      Process.send_after(self(), :check, 1000)
      {:noreply, state}
    else
      {:stop, :normal, state}
    end
  end

  defp register(%{peer: peer} = link, bound_only) do
    with generation when is_integer(generation) <- generation(peer),
         {:ok, reply} <- Tether.call(peer, "bind", 2500),
         {:ok, token} <- token(reply, bound_only),
         ^generation <- generation(peer) do
      %{link | generation: generation, token: token}
    else
      _ ->
        Tether.kick(peer)
        %{link | generation: nil, token: nil}
    end
  end

  defp token({"ready", token}, _) when byte_size(token) == 16, do: {:ok, token}
  defp token("ready", false), do: {:ok, nil}
  defp token(_, _), do: :error

  defp generation(peer) do
    case Tether.info(peer) do
      {:ok, %{status: :up, revision: 6, version: 2, tls: %{version: :"tlsv1.3"}, connections: n}} ->
        n

      _ ->
        nil
    end
  end

  @impl true
  def handle_call(:ready, _, state) do
    {:reply, active?(state) and Enum.all?(@roles, &current?(state.links[&1])), state}
  end

  def handle_call(:pair, _, state) do
    first = state.links["control"]
    second = state.links["data"]

    reply =
      if active?(state) and current?(first) and current?(second) and
           is_binary(first.token) and is_binary(second.token),
         do: {:ok, first.peer, {first.token, second.token}, state.config.receipt},
         else: :error

    {:reply, reply, state}
  end

  def handle_call(:admission, _, state) do
    reply = if current?(state.links["control"]), do: lookup(state, "data"), else: :error
    {:reply, reply, state}
  end

  def handle_call({:link, role}, _, state), do: {:reply, lookup(state, role), state}

  defp lookup(state, role) do
    link = state.links[role]

    if active?(state) and current?(link),
      do: {:ok, link.peer, link.generation, state.config.receipt},
      else: :error
  end

  defp active?(state),
    do:
      not Node.alive?() and Node.get_cookie() == :nocookie and
        mono() < state.deadline and now() < state.config.receipt["expires_at_ms"] and
        state.config.active?.() == true

  defp current?(%{generation: n, peer: peer}) when is_integer(n), do: n == generation(peer)
  defp current?(_), do: false

  defp local(worker, request) do
    GenServer.call(worker, request, 1000)
  catch
    :exit, _ -> :error
  end

  @impl true
  def terminate(_, state) do
    for {_, link} <- state.links do
      Tether.unwatch(link.ref)
      Tether.stop(link.peer)
    end

    :ok
  end

  @impl true
  def format_status(status), do: Map.new(status, fn {key, _} -> {key, :redacted} end)

  defp now, do: System.system_time(:millisecond)
  defp mono, do: System.monotonic_time(:millisecond)
end
