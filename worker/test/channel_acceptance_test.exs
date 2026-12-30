defmodule IxwayWorker.ChannelAcceptanceTest do
  use ExUnit.Case, async: false

  alias IxwayWorker.Channel
  alias IxwayWorker.Control.Identity
  alias IxwayWorker.Transport.Wire
  alias Tether.Authority

  @installation "11111111-1111-4111-8111-111111111111"
  @device "22222222-2222-4222-8222-222222222222"
  @digest String.duplicate("a", 64)
  @other String.duplicate("b", 64)
  @ip {127, 0, 0, 1}

  defmodule Endpoint do
    @behaviour Tether.Handler
    @impl true
    def handle_call("bind", %{assigns: %{token: token}}), do: {"ready", token}
    def handle_call(_, _), do: "refused"
  end

  setup do
    ca = Authority.new("test", days: 1)
    gateway = Authority.issue(ca, "gateway", :server, days: 1)

    site = [
      host: @ip,
      port: 1,
      server: "gateway",
      server_sha256: Authority.fingerprint(gateway.certificate),
      root: ca.certificate,
      installation_id: @installation,
      device_id: @device,
      public_key_sha256: @digest
    ]

    %{ca: ca, gateway: gateway, site: site}
  end

  defp installed(c, options \\ []) do
    current? = Keyword.get(options, :current?, fn _ -> true end)

    {:ok, channel} =
      if options[:identity],
        do: Identity.start(c.site),
        else: Channel.start_link(Keyword.put(c.site, :current?, current?))

    {:ok, key} = Channel.public_key(channel)
    cert = Authority.certify(c.ca, "serving", key, :client, days: 1)
    expires = DateTime.to_unix(Authority.expires(cert), :millisecond)
    wall = if options[:short], do: expires - 601_000, else: System.system_time(:millisecond)
    mono = :sys.get_state(channel).deadline - 300_000
    elapsed = options[:elapsed] || :atomics.new(1, [])

    clock = fn ->
      delta = :atomics.get(elapsed, 1)
      {mono + delta, wall + delta}
    end

    :sys.replace_state(channel, &%{&1 | clock: clock})
    assert {:ok, leaf} = Channel.install(channel, cert)

    receipt = %{
      "schema_version" => 1,
      "channel_sha256" => leaf,
      "public_key_sha256" => @digest,
      "expires_at_ms" => wall + 900_000,
      "scopes" => ~w(inventory:write desired:read),
      "fence" => %{
        "installation_id" => @installation,
        "device_id" => @device,
        "device_boot_id" => "boot",
        "enrollment_generation" => 1,
        "session_generation" => 1,
        "runtime_id" => nil,
        "runtime_boot_id" => nil,
        "desired_generation" => 0
      }
    }

    {channel, receipt, mono, fn seconds -> :atomics.put(elapsed, 1, :timer.seconds(seconds)) end}
  end

  defp identity(receipt) do
    %{
      "schema_version" => 2,
      "resource_id" => "mac-" <> @device,
      "deployment_id" => "deployment",
      "public_key_sha256" => @digest,
      "policy_sha256" => @digest,
      "revision_sha256" => @digest,
      "evidence_sha256" => @digest,
      "fence" => %{
        receipt["fence"]
        | "runtime_id" => "runtime",
          "runtime_boot_id" => "worker",
          "desired_generation" => 1
      }
    }
  end

  defp tick_and_close(channel, expire) do
    watch = Process.monitor(channel)
    expire.()
    send(channel, :check)
    assert_receive {:DOWN, ^watch, :process, ^channel, :normal}, 2_000
  end

  test "without independent authority even an exact identity receipt cannot extend setup", c do
    for opts <- [
          [identity: true],
          [current?: fn _ -> false end],
          [current?: fn _ -> :unknown end]
        ] do
      {channel, receipt, _, advance} = installed(c, opts)
      advance.(299)
      if opts[:identity], do: assert(:ok = Identity.accept(channel, receipt))
      assert {:error, :invalid_session} = Channel.accept(channel, receipt)
      assert {:ok, _} = Channel.public_key(channel)
      tick_and_close(channel, fn -> advance.(300) end)
      refute Identity.current?(channel, receipt)
    end
  end

  test "setup cannot expire during the independent session check", c do
    elapsed = :atomics.new(1, [])

    {channel, receipt, _, _} =
      installed(c,
        elapsed: elapsed,
        current?: fn _ ->
          :atomics.put(elapsed, 1, 300_000)
          true
        end
      )

    tick_and_close(channel, fn ->
      assert {:error, :invalid_session} = Channel.accept(channel, receipt)
    end)
  end

  test "a short certificate bounds the receipt even when setup is almost over", c do
    {channel, receipt, mono, advance} = installed(c, short: true)
    advance.(299)
    assert {:ok, window} = Channel.accept(channel, receipt)
    assert window.deadline == mono + 601_000
    advance.(600)
    assert window.valid?.()
    assert {:error, :invalid_state} = Channel.link(channel)

    tick_and_close(channel, fn ->
      advance.(601)
      refute window.valid?.()
    end)
  end

  test "only the installed leaf, site, durable key and exact scopes can start the wait", c do
    {channel, receipt, _, _} = installed(c)

    for changed <- [
          %{receipt | "channel_sha256" => @other},
          %{receipt | "public_key_sha256" => @other},
          %{receipt | "scopes" => ["desired:read"]},
          Map.put(receipt, "expired", false),
          Map.update!(receipt, "expires_at_ms", &(&1 + 1)),
          put_in(receipt, ["fence", "device_id"], @installation),
          put_in(receipt, ["fence", "installation_id"], @device)
        ] do
      assert {:error, :invalid_session} = Channel.accept(channel, changed)
    end

    assert {:ok, window} = Channel.accept(channel, receipt)
    assert :ok = Channel.close(channel)
    refute window.valid?.()
  end

  test "a later bind uses exactly the held receipt and both roles without renewing expiry", c do
    owner = self()

    listener =
      start_supervised!(
        {Tether.Listener,
         [
           ip: @ip,
           port: 0,
           protocol: "ixway.inference-device",
           versions: [2],
           transport: :tls,
           identity: fn -> c.gateway end,
           hello: %{"installation_id" => @installation, "offer" => Wire.offer()},
           authenticate: fn %{"role" => role, "receipt" => receipt}, %{certificate: der} ->
             if receipt["channel_sha256"] == Authority.fingerprint(der) do
               send(owner, {:hello, role, receipt})
               {:ok, role, %{token: :crypto.strong_rand_bytes(16)}}
             else
               {:error, :refused}
             end
           end,
           handler: Endpoint
         ]}
      )

    c = %{c | site: Keyword.replace!(c.site, :port, Tether.address(listener))}
    {channel, receipt, mono, advance} = installed(c)
    identity = identity(receipt)

    callbacks = [
      admit: fn _ ->
        send(owner, :admitted)
        {:error, :closed}
      end,
      serve: fn _, _ -> send(owner, :served) end,
      reconcile: fn _, _ -> {:error, :unknown} end
    ]

    assert {:ok, window} = Channel.accept(channel, receipt)
    assert window.deadline == mono + 900_000
    advance.(600)
    assert {:error, :invalid_state} = Channel.accept(channel, receipt)

    for changed <- [
          Map.update!(receipt, "expires_at_ms", &(&1 - 1)),
          Map.update!(receipt, "expires_at_ms", &(&1 + 1)),
          put_in(receipt, ["fence", "session_generation"], 2)
        ] do
      assert {:error, :invalid_session} =
               Channel.connect(channel, changed, identity(changed), callbacks)
    end

    assert {:error, :invalid_session} =
             Channel.connect(channel, receipt, %{identity | "resource_id" => "wrong"}, callbacks)

    assert is_nil(:sys.get_state(channel).worker)
    refute_received {:hello, _, _}

    assert :ok = Channel.connect(channel, receipt, identity, callbacks)
    assert_receive {:hello, "control", ^receipt}, 2_000
    assert_receive {:hello, "data", ^receipt}, 2_000
    assert registered?(channel, 200)
    assert :sys.get_state(channel).deadline == window.deadline
    assert {:error, :invalid_state} = Channel.connect(channel, receipt, identity, callbacks)
    refute_received {:hello, _, _}
    refute_received :admitted
    refute_received :served

    tick_and_close(channel, fn ->
      advance.(900)
      refute window.valid?.()
      refute match?({:ok, _}, Channel.link(channel))
    end)
  end

  defp registered?(_, 0), do: false

  defp registered?(channel, tries) do
    case Channel.link(channel) do
      {:ok, _} ->
        true

      {:error, :unavailable} ->
        Process.sleep(10)
        registered?(channel, tries - 1)
    end
  end
end
