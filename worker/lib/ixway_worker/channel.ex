defmodule IxwayWorker.Channel do
  @moduledoc """
  Experimental one-session dialer and in-memory serving key owner.

  Start this temporary child after local opt-in, separately from the physical
  work journal. Pin the approved server, issuer, installation, device and
  durable key fingerprint in local configuration. Only the public point and a domain-specific proof
  go to the issuer. Give the same certified leaf to install/2 and to the signed
  service completing the device enrollment or session proof. The long-lived
  device signing key stays in secure storage outside this worker.

  The trusted current? callback checks the committed session and ongoing
  permission to maintain the channel. Losing either permanently retires
  this child. Replace it with a new key and a new proof on rotation. A
  successful report grants no execution authority. Every admission still
  needs a local journal, capacity and workload checks. Never re-send work
  after a link failure.
  """

  use GenServer, restart: :temporary

  alias IxwayWorker.Transport
  alias IxwayWorker.Transport.Wire
  alias Tether.Authority

  @derive {Inspect, only: []}
  defstruct [:worker, :pair, :identity]
  @opaque t :: %__MODULE__{}
  @type error :: {:error, atom()}
  @type window :: %{deadline: integer(), valid?: (-> boolean())}
  @keys ~w(host port server server_sha256 root installation_id device_id public_key_sha256 current?)a
  @callbacks ~w(admit reconcile serve)a
  @setup_ms 300_000
  @tick 500

  @doc "Begin a new, unconnected session with a fresh local TLS key."
  @spec start_link(options :: keyword()) :: GenServer.on_start()
  def start_link(options) do
    if valid?(options),
      do: GenServer.start_link(__MODULE__, Map.new(options)),
      else: {:error, :invalid_configuration}
  end

  @doc "Return only the public P-256 point to the approved certificate issuer."
  @spec public_key(channel :: pid()) :: {:ok, binary()} | error()
  def public_key(channel), do: call(channel, :public)

  @doc """
  Prove possession for this device's pending enrollment. This accepts only
  a canonical nonce and request digest. It never signs caller-provided text.
  The independent device key must approve the same enrollment separately.
  """
  @spec certification(channel :: pid(), challenge :: binary(), digest :: binary()) ::
          {:ok, binary()} | error()
  def certification(channel, challenge, digest)
      when is_binary(challenge) and byte_size(challenge) == 43 do
    with {:ok, <<_::256>> = bytes} <- Base.url_decode64(challenge, padding: false),
         ^challenge <- Base.url_encode64(bytes, padding: false),
         true <- digest?(digest) do
      call(channel, {:certification, challenge, digest})
    else
      _ -> {:error, :invalid_request}
    end
  end

  def certification(_, _, _), do: {:error, :invalid_request}

  @doc "Accept one short-lived, operator-certified client leaf for this exact local key."
  @spec install(channel :: pid(), der :: binary()) :: {:ok, String.t()} | error()
  def install(channel, der) when is_binary(der) and byte_size(der) in 1..16_384,
    do: call(channel, {:install, der})

  def install(_, _), do: {:error, :untrusted_leaf}

  @doc """
  Hold the installed key for one independently current receipt without dialing.
  The local window checks only time and key lifetime. It grants no authority.
  A subsequent connect must present the same receipt and cannot renew the window.
  """
  @spec accept(pid(), map()) :: {:ok, window()} | error()
  def accept(channel, receipt), do: call(channel, {:accept, receipt})

  @doc "Use one authenticated enrollment receipt and independently reviewed deployment."
  @spec connect(channel :: pid(), receipt :: map(), identity :: map(), callbacks :: keyword()) ::
          :ok | error()
  def connect(channel, receipt, identity, callbacks),
    do: call(channel, {:connect, receipt, identity, callbacks})

  @doc "Get an opaque reference to these two current, authenticated connections."
  @spec link(channel :: pid()) :: {:ok, t()} | error()
  def link(channel), do: call(channel, :link)

  @doc "Send one fresh, current availability document. Never replay upon reconnect."
  @spec report(link :: t(), report :: map()) :: :ok | error()
  def report(%__MODULE__{worker: worker, pair: pair, identity: id}, %{"identity" => id} = report),
    do: Transport.report(worker, pair, report)

  def report(_, _), do: {:error, :wrong_identity}

  @doc "Retire this key and both connections. Physical custody remains independently held."
  @spec close(channel :: pid()) :: :ok | error()
  def close(channel), do: call(channel, :close)

  defp call(channel, request) do
    GenServer.call(channel, request, 3000)
  catch
    :exit, _ -> {:error, :unavailable}
  end

  defp valid?(opts) do
    with true <- Keyword.keyword?(opts) and Enum.sort(Keyword.keys(opts)) == Enum.sort(@keys),
         cfg = Map.new(opts) do
      not Node.alive?() and Node.get_cookie() == :nocookie and
        :inet.is_ip_address(cfg.host) and cfg.port in 1..65_535 and
        is_binary(cfg.server) and byte_size(cfg.server) in 1..128 and
        is_binary(cfg.root) and byte_size(cfg.root) in 1..16_384 and
        digest?(cfg.public_key_sha256) and digest?(cfg.server_sha256) and
        uuid?(cfg.installation_id) and uuid?(cfg.device_id) and is_function(cfg.current?, 1)
    end
  end

  defp digest?(id), do: is_binary(id) and Regex.match?(~r/\A[a-f0-9]{64}\z/, id)

  defp uuid?(id),
    do: is_binary(id) and Regex.match?(~r/\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/, id)

  @impl true
  def init(config) do
    Process.flag(:trap_exit, true)
    Process.send_after(self(), :check, @tick)

    {:ok,
     %{
       config: config,
       key: Authority.key(),
       leaf: nil,
       worker: nil,
       clock: &clock/0,
       deadline: System.monotonic_time(:millisecond) + @setup_ms,
       guard: nil,
       identity: nil
     }}
  end

  @impl true
  def handle_call(:close, _, state), do: {:stop, :normal, :ok, state}

  def handle_call(:public, _, %{key: %{public: point}} = state),
    do: {:reply, if(live?(state), do: {:ok, point}, else: {:error, :expired}), state}

  def handle_call({:certification, token, digest}, _, %{leaf: nil, worker: nil} = state) do
    if live?(state) do
      config = state.config

      message =
        Enum.join(
          [
            "ixway.channel-proof.v1",
            config.installation_id,
            config.device_id,
            config.public_key_sha256,
            token,
            digest
          ],
          "\n"
        )

      key = :public_key.der_decode(:ECPrivateKey, state.key.key)
      {:reply, {:ok, :public_key.sign(message, :sha256, key)}, state}
    else
      {:reply, {:error, :expired}, state}
    end
  end

  def handle_call({:install, der}, _, %{key: key, leaf: nil, worker: nil} = state) do
    {mono, wall} = state.clock.()

    with true <- mono < state.deadline,
         {:ok, expires} <- certified(der, key.public, state.config.root, wall) do
      leaf = %{der: der, start: wall, expires: expires, deadline: mono + (expires - wall)}
      {:reply, {:ok, Authority.fingerprint(der)}, %{state | leaf: leaf}}
    else
      _ -> {:reply, {:error, :untrusted_leaf}, state}
    end
  end

  def handle_call({:accept, receipt}, _, %{guard: nil, worker: nil} = state) do
    case hold(state, receipt) do
      {:ok, held} -> {:reply, {:ok, Map.take(held.guard, [:deadline, :valid?])}, held}
      :error -> {:reply, {:error, :invalid_session}, state}
    end
  end

  def handle_call({:connect, receipt, identity, callbacks}, _, %{worker: nil} = state) do
    with true <- matching?(state.config, receipt, identity, callbacks),
         {:ok, held} <- hold(state, receipt) do
      case dial(held, receipt, identity, callbacks) do
        {:ok, pid} -> {:reply, :ok, %{held | key: nil, worker: pid, identity: identity}}
        _ -> {:reply, {:error, :invalid_session}, held}
      end
    else
      _ -> {:reply, {:error, :invalid_session}, state}
    end
  end

  def handle_call(:link, _, %{worker: worker} = state) when is_pid(worker) do
    with true <- state.guard.active?.(),
         {:ok, pair} <- Transport.binding(worker) do
      {:reply, {:ok, %__MODULE__{worker: worker, pair: pair, identity: state.identity}}, state}
    else
      _ -> {:reply, {:error, :unavailable}, state}
    end
  end

  def handle_call(_, _, state), do: {:reply, {:error, :invalid_state}, state}

  @impl true
  def handle_info(:check, state) do
    if live?(state) do
      Process.send_after(self(), :check, @tick)
      {:noreply, state}
    else
      {:stop, :normal, state}
    end
  end

  def handle_info({:EXIT, worker, _}, %{worker: worker} = state), do: {:stop, :normal, state}

  @impl true
  def terminate(_, state) do
    if state.guard, do: state.guard.retire.()
    if state.worker, do: GenServer.stop(state.worker, :normal, 2500)
    :ok
  catch
    :exit, _ -> :ok
  end

  @impl true
  def format_status(status), do: Map.new(status, fn {key, _} -> {key, :redacted} end)

  defp live?(%{guard: nil} = state) do
    {mono, wall} = state.clock.()

    mono < state.deadline and
      (is_nil(state.leaf) or
         (mono < state.leaf.deadline and wall >= state.leaf.start and wall < state.leaf.expires))
  end

  defp live?(state), do: state.guard.active?.()

  # Direct callers can still connect during setup. Once authenticated, even
  # an unsuccessful dial leaves the receipt and both original limits fixed.
  defp hold(%{guard: nil, config: cfg, leaf: leaf} = state, receipt) do
    {mono, wall} = state.clock.()

    with true <- not is_nil(leaf) and live?(state),
         :ok <- Wire.validate(:receipt, receipt),
         true <- receipt["fence"]["installation_id"] == cfg.installation_id,
         true <- receipt["fence"]["device_id"] == cfg.device_id,
         true <- receipt["public_key_sha256"] == cfg.public_key_sha256,
         true <- receipt["channel_sha256"] == Authority.fingerprint(leaf.der),
         remaining = receipt["expires_at_ms"] - wall,
         true <- remaining in 1..900_000,
         deadline = min(leaf.deadline, mono + remaining),
         expires = min(leaf.expires, receipt["expires_at_ms"]),
         guard = guard(cfg.current?, receipt, state.clock, wall, deadline, expires),
         true <- guard.active?.() and live?(state) do
      {:ok, %{state | guard: guard, deadline: deadline}}
    else
      _ -> :error
    end
  end

  defp hold(%{guard: guard} = state, receipt) do
    if guard.receipt === receipt and guard.active?.(), do: {:ok, state}, else: :error
  end

  defp matching?(cfg, receipt, identity, callbacks) do
    Wire.current?(identity, receipt) and identity["resource_id"] == "mac-" <> cfg.device_id and
      Keyword.keyword?(callbacks) and Enum.sort(Keyword.keys(callbacks)) == @callbacks and
      is_function(callbacks[:admit], 1) and is_function(callbacks[:serve], 2) and
      is_function(callbacks[:reconcile], 2)
  end

  defp dial(state, receipt, identity, callbacks) do
    guard = state.guard
    cfg = state.config
    tls = Authority.identity(state.leaf.der, state.key.key, cfg.root)
    admit = callbacks[:admit]

    Transport.start_link(
      host: cfg.host,
      port: cfg.port,
      server: cfg.server,
      server_sha256: cfg.server_sha256,
      identity: fn -> tls end,
      receipt: receipt,
      bound_only: true,
      active?: guard.active?,
      admit: fn assignment ->
        if assignment["identity"] === identity and guard.active?.(),
          do: admit.(assignment),
          else: {:error, :withdrawn}
      end,
      serve: callbacks[:serve],
      reconcile: callbacks[:reconcile]
    )
  end

  defp guard(current?, receipt, clock, start, deadline, expires) do
    owner = self()
    last = :atomics.new(1, [])
    :atomics.put(last, 1, start)
    retire = fn -> :atomics.put(last, 1, 0) end
    valid? = fn -> Process.alive?(owner) and timely?(last, clock, deadline, expires) end

    active? = fn ->
      if valid?.() and authorized?(current?, receipt) and valid?.() do
        true
      else
        retire.()
        false
      end
    end

    %{receipt: receipt, deadline: deadline, valid?: valid?, active?: active?, retire: retire}
  end

  # The channel, transport and controller can sample concurrently. Never
  # overwrite a withdrawal or mistake an older concurrent sample for rollback.
  defp timely?(last, clock, deadline, expires) do
    previous = :atomics.get(last, 1)
    {mono, wall} = clock.()

    if previous > 0 and wall >= previous and wall < expires and mono < deadline do
      case :atomics.compare_exchange(last, 1, previous, wall) do
        :ok -> true
        0 -> false
        _ -> timely?(last, clock, deadline, expires)
      end
    else
      :atomics.put(last, 1, 0)
      false
    end
  end

  defp authorized?(current?, receipt) do
    current?.(receipt) == true
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp certified(der, point, root, wall) do
    with true <- Authority.for?(der, :client) and not Authority.for?(der, :server),
         %DateTime{} = expiry <- Authority.expires(der),
         expires = DateTime.to_unix(expiry, :millisecond),
         true <- (expires - wall) in 1..86_400_000,
         {:ok, {{_, {:ECPoint, ^point}, _}, _}} <-
           :public_key.pkix_path_validation(root, [der], []) do
      {:ok, expires}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp clock, do: {System.monotonic_time(:millisecond), System.system_time(:millisecond)}
end
