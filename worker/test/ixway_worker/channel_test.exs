defmodule IxwayWorker.ChannelTest do
  use ExUnit.Case, async: false

  alias IxwayWorker.Channel
  alias IxwayWorker.Transport.Wire
  alias Tether.Authority

  @install "11111111-1111-4111-8111-111111111111"
  @device "22222222-2222-4222-8222-222222222222"
  @digest String.duplicate("a", 64)
  @ip {127, 0, 0, 1}
  @identity %{
    "schema_version" => 2,
    "resource_id" => "mac-" <> @device,
    "deployment_id" => "deployment",
    "public_key_sha256" => @digest,
    "policy_sha256" => @digest,
    "revision_sha256" => @digest,
    "evidence_sha256" => @digest,
    "fence" => %{
      "installation_id" => @install,
      "device_id" => @device,
      "device_boot_id" => "boot",
      "enrollment_generation" => 1,
      "session_generation" => 1,
      "runtime_id" => "runtime",
      "runtime_boot_id" => "worker",
      "desired_generation" => 1
    }
  }

  defmodule Endpoint do
    @moduledoc false
    @behaviour Tether.Handler
    @impl true
    def handle_call("bind", %{assigns: %{legacy: true}}), do: "ready"
    def handle_call("bind", %{assigns: c}), do: {"ready", c.token}

    def handle_call({"availability", {token, _}, doc}, %{assigns: %{token: token, owner: owner}}) do
      send(owner, {:report, doc})
      "recorded"
    end

    def handle_call(_, _), do: "refused"
  end

  setup ctx do
    owner = self()
    ca = Authority.new("test", days: 1)
    gateway = Authority.issue(ca, "gateway", :server, days: 1)
    current = :atomics.new(1, [])
    :atomics.put(current, 1, 1)
    legacy = Map.get(ctx, :legacy, false)

    listener =
      start_supervised!(
        {Tether.Listener,
         [
           ip: @ip,
           port: 0,
           protocol: "ixway.inference-device",
           versions: [2],
           transport: :tls,
           identity: fn -> gateway end,
           hello: %{"installation_id" => @install, "offer" => Wire.offer()},
           authenticate: fn %{"role" => role, "receipt" => receipt}, %{certificate: der} ->
             if receipt["channel_sha256"] == Authority.fingerprint(der) do
               {:ok, role, %{token: :crypto.strong_rand_bytes(16), owner: owner, legacy: legacy}}
             else
               {:error, :refused}
             end
           end,
           handler: Endpoint
         ]}
      )

    opts = [
      host: @ip,
      port: Tether.address(listener),
      server: "gateway",
      server_sha256: Authority.fingerprint(gateway.certificate),
      root: ca.certificate,
      installation_id: @install,
      device_id: @device,
      public_key_sha256: @digest,
      current?: fn _ -> :atomics.get(current, 1) == 1 end
    ]

    channel = start_supervised!({Channel, opts})
    {:ok, key} = Channel.public_key(channel)
    cert = Authority.certify(ca, "serving", key, :client, days: 1)

    receipt = %{
      "schema_version" => 1,
      "channel_sha256" => Authority.fingerprint(cert),
      "public_key_sha256" => @digest,
      "expires_at_ms" => now() + 150_000,
      "scopes" => ~w(inventory:write desired:read),
      "fence" => %{
        @identity["fence"]
        | "runtime_id" => nil,
          "runtime_boot_id" => nil,
          "desired_generation" => 0
      }
    }

    callbacks = [
      admit: fn _ -> {:error, :unavailable} end,
      serve: fn _, _ -> :ok end,
      reconcile: fn _, _ -> {:error, :unknown} end
    ]

    %{
      channel: channel,
      key: key,
      cert: cert,
      ca: ca,
      opts: opts,
      receipt: receipt,
      current: current,
      callbacks: callbacks,
      listener: listener
    }
  end

  defp open(c) do
    assert {:ok, _} = Channel.install(c.channel, c.cert)
    assert :ok = Channel.connect(c.channel, c.receipt, @identity, c.callbacks)
  end

  defp now, do: System.system_time(:millisecond)

  defp report,
    do: %{
      "schema_version" => 2,
      "identity" => @identity,
      "available" => false,
      "reason" => "paused",
      "observed_at_ms" => now(),
      "sequence" => 1,
      "valid_for_ms" => 10_000,
      "owner_resume" => false,
      "operator_resume" => false
    }

  defp wait(fun, tries \\ 240)
  defp wait(fun, 0), do: assert(fun.())

  defp wait(fun, n) do
    unless fun.() do
      Process.sleep(10)
      wait(fun, n - 1)
    end
  end

  test "the local key is fresh and one exact trusted client leaf is accepted", c do
    second = start_supervised!({Channel, c.opts}, id: make_ref())
    {:ok, another} = Channel.public_key(second)
    assert <<4, _::binary-size(64)>> = c.key
    assert c.key != another
    foreign = Authority.new("untrusted")

    for leaf <- [
          nil,
          <<0>>,
          :binary.copy("z", 16385),
          Authority.certify(c.ca, "wrong", another, :client, days: 1),
          Authority.certify(foreign, "wrong", c.key, :client, days: 1),
          Authority.certify(c.ca, "wrong", c.key, :server, days: 1),
          Authority.certify(c.ca, "wrong", c.key, :client, days: 2)
        ] do
      assert {:error, :untrusted_leaf} = Channel.install(c.channel, leaf)
    end

    assert {:ok, digest} = Channel.install(c.channel, c.cert)
    assert digest == c.receipt["channel_sha256"]
    assert {:error, _} = Channel.install(c.channel, c.cert)
    assert :ok = Channel.close(c.channel)
  end

  test "session binding rejects substitutions before it dials", c do
    assert {:error, _} = Channel.connect(c.channel, c.receipt, @identity, c.callbacks)
    {:ok, _} = Channel.install(c.channel, c.cert)

    for changed <- [
          put_in(c.receipt["fence"]["device_id"], @install),
          put_in(c.receipt["fence"]["installation_id"], @device),
          put_in(c.receipt["fence"]["session_generation"], 2),
          %{c.receipt | "public_key_sha256" => String.duplicate("b", 64)},
          %{c.receipt | "channel_sha256" => String.duplicate("c", 64)},
          %{c.receipt | "expires_at_ms" => now() - 1},
          %{c.receipt | "scopes" => ["desired:read"]}
        ] do
      assert {:error, :invalid_session} =
               Channel.connect(c.channel, changed, @identity, c.callbacks)
    end

    assert {:error, _} =
             Channel.connect(
               c.channel,
               c.receipt,
               %{@identity | "resource_id" => "alias"},
               c.callbacks
             )

    assert {:error, _} =
             Channel.connect(c.channel, c.receipt, @identity, [unknown: 1] ++ c.callbacks)

    assert Tether.peers(c.listener) == %{} or Tether.peers(c.listener) == []
    assert {:error, _} = Channel.start_link(Keyword.put(c.opts, :public_key_sha256, "invalid"))
    assert {:error, _} = Channel.start_link(Keyword.put(c.opts, :cookie, "forbidden"))
  end

  test "a retired session closes its peers and never reactivates an old reference", c do
    open(c)
    wait(fn -> match?({:ok, _}, Channel.link(c.channel)) end)
    {:ok, link} = Channel.link(c.channel)
    refute inspect(link) =~ @device
    assert {:error, _} = Channel.connect(c.channel, c.receipt, @identity, c.callbacks)
    msg = report()
    assert :ok = Channel.report(link, msg)
    assert_receive {:report, ^msg}

    assert {:error, :wrong_identity} =
             Channel.report(link, put_in(msg["identity"]["fence"]["session_generation"], 2))

    :atomics.put(c.current, 1, 0)
    assert {:error, _} = Channel.report(link, msg)
    :atomics.put(c.current, 1, 1)
    wait(fn -> not Process.alive?(c.channel) end)
    assert {:error, _} = Channel.report(link, msg)
    refute_receive {:report, _}, 50
  end

  test "a redial cannot reuse a delayed report from the previous data connection", c do
    open(c)
    wait(fn -> match?({:ok, _}, Channel.link(c.channel)) end)
    {:ok, link} = Channel.link(c.channel)
    Tether.kick(Tether.whereis(c.listener, "data"))
    wait(fn -> match?({:ok, other} when other != link, Channel.link(c.channel)) end, 600)
    assert {:error, _} = Channel.report(link, report())
    refute_receive {:report, _}, 50
    {:ok, current} = Channel.link(c.channel)
    assert :ok = Channel.report(current, report())
    assert_receive {:report, _}
  end

  test "session expiry retires its link even with a permissive local callback", c do
    open(put_in(c.receipt["expires_at_ms"], now() + 1_400))
    wait(fn -> match?({:ok, _}, Channel.link(c.channel)) end)
    {:ok, link} = Channel.link(c.channel)
    wait(fn -> not Process.alive?(c.channel) end, 400)
    assert {:error, _} = Channel.report(link, report())
    refute_receive {:report, _}, 50
  end

  @tag :legacy
  test "an earlier listener without paired registration cannot authorize serving", c do
    open(c)
    Process.sleep(300)
    assert {:error, _} = Channel.link(c.channel)
    assert :ok = Channel.close(c.channel)
  end
end
