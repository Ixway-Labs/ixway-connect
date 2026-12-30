defmodule IxwayWorker.TransportTest do
  use ExUnit.Case, async: false

  alias IxwayWorker.Transport, as: Device
  alias IxwayWorker.Transport.Wire
  alias Tether.{Authority, Stream}

  @ip {127, 0, 0, 1}
  @digest String.duplicate("a", 64)
  @identity %{
    "schema_version" => 2,
    "fence" => %{
      "installation_id" => "test-installation",
      "device_id" => "test-device",
      "device_boot_id" => "boot",
      "enrollment_generation" => 1,
      "session_generation" => 1,
      "runtime_id" => "runtime",
      "runtime_boot_id" => "runtime-boot",
      "desired_generation" => 1
    },
    "resource_id" => "cpu",
    "deployment_id" => "deployment",
    "public_key_sha256" => @digest,
    "policy_sha256" => @digest,
    "revision_sha256" => @digest,
    "evidence_sha256" => @digest
  }

  defmodule Endpoint do
    @moduledoc false
    @behaviour Tether.Handler

    @impl true
    def handle_call("bind", _), do: "ready"

    def handle_call({"availability", report}, %{assigns: {owner, "control"}}) do
      send(owner, {:report, report})
      "recorded"
    end
  end

  defp now, do: System.system_time(:millisecond)

  defp assignment do
    %{
      "schema_version" => 2,
      "session_id" => "session",
      "turn_id" => "turn",
      "attempt_id" => "attempt",
      "operation" => "chat_completions",
      "identity" => @identity,
      "deadline_ms" => now() + 30_000,
      "owner_epoch" => 1,
      "max_request_bytes" => 1_000_000,
      "max_response_bytes" => 1_000_000,
      "max_output_tokens" => 256
    }
  end

  defp query(assignment) do
    {:ok, hash} = Wire.digest(assignment)

    %{
      "schema_version" => 2,
      "assignment_sha256" => hash,
      "attempt_id" => assignment["attempt_id"]
    }
  end

  defp outcome(query) do
    Map.merge(query, %{"execution" => "completed", "reason" => "none", "delivery" => "complete"})
  end

  setup do
    owner = self()
    ca = Authority.new("test", days: 1)
    gateway = Authority.issue(ca, "gateway", :server, days: 1)
    device = Authority.issue(ca, "device", :client, days: 1)
    der = device.certificate
    {:ok, controls} = Agent.start_link(fn -> true end)

    receipt = %{
      "schema_version" => 1,
      "channel_sha256" => Authority.fingerprint(der),
      "public_key_sha256" => @digest,
      "expires_at_ms" => now() + 300_000,
      "scopes" => ~w(inventory:write desired:read),
      "fence" => %{
        @identity["fence"]
        | "runtime_id" => nil,
          "runtime_boot_id" => nil,
          "desired_generation" => 0
      }
    }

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
           stream_window_bytes: 65_536,
           hello: %{"installation_id" => "test-installation", "offer" => Wire.offer()},
           authenticate: fn
             %{"role" => role, "receipt" => ^receipt}, %{certificate: ^der} ->
               if role == "control" and not Agent.get(controls, & &1),
                 do: {:error, :refused},
                 else: {:ok, role, {owner, role}}

             _, _ ->
               {:error, :refused}
           end,
           handler: Endpoint
         ]}
      )

    options = [
      host: @ip,
      port: Tether.address(listener),
      server: "gateway",
      server_sha256: Authority.fingerprint(gateway.certificate),
      receipt: receipt,
      identity: fn -> device end,
      active?: fn -> true end,
      admit: fn a ->
        send(owner, :admitted)
        {:ok, a}
      end,
      serve: fn _, _ -> :ok end,
      reconcile: fn action, q ->
        send(owner, action)
        {:ok, outcome(q)}
      end
    ]

    %{options: options, listener: listener, assignment: assignment(), ca: ca, controls: controls}
  end

  defp eventual(fun, tries \\ 300)
  defp eventual(fun, 0), do: assert(fun.())

  defp eventual(fun, tries) do
    unless fun.() do
      Process.sleep(15)
      eventual(fun, tries - 1)
    end
  end

  defp start(c, overrides) do
    start_supervised!({Device, Keyword.merge(c.options, overrides)}, id: make_ref())
  end

  defp connect(c, overrides \\ []) do
    worker = start(c, overrides)
    eventual(fn -> Device.ready?(worker) end)
    worker
  end

  defp control(c), do: Tether.whereis(c.listener, "control")
  defp data(c), do: Tether.whereis(c.listener, "data")

  defp request(c, body) do
    {:ok, io} = Stream.open(data(c), {"turn", c.assignment})
    :ok = Stream.send(io, body)
    :ok = Stream.close(io)
    io
  end

  defp read_all(io, total) do
    case Device.read(io) do
      {:ok, chunk} when byte_size(chunk) in 1..16_384 -> read_all(io, total + byte_size(chunk))
      :eof -> total
    end
  end

  test "both device lanes refuse to widen the receive window before opening a stream", c do
    worker = connect(c)

    for role <- ["control", "data"] do
      assert {:ok, peer, _, _} = GenServer.call(worker, {:link, role})
      assert {:error, {:invalid, :window}} = Stream.open(peer, "unused", window: 65_537)
      assert {:ok, []} = Tether.streams(peer)
    end

    assert Device.ready?(worker)
  end

  test "independent TLS control and data lanes carry a complete checked response", c do
    owner = self()

    connect(c,
      serve: fn a, io ->
        send(owner, {:read, read_all(io, 0)})
        :ok = Device.status(io, 200, [{"content-type", "text/event-stream"}])
        :ok = Device.write(io, "ok")
        :ok = Device.finish(io, outcome(query(a)))
      end
    )

    for peer <- [control(c), data(c)] do
      assert {:ok, %{revision: 6, version: 2, tls: %{version: :"tlsv1.3"}}} = Tether.info(peer)
    end

    refute Node.alive?()
    assert Node.get_cookie() == :nocookie
    io = request(c, :binary.copy("x", 72_123))
    assert_receive :admitted
    assert_receive {:read, 72_123}, 3000

    assert <<1, 3::32, 200::16, 2, 2, 2::32, "ok", 3, len::32, json::binary-size(len)>> =
             Enum.into(io, "")

    assert :ok = Wire.check_receipt(:outcome, :json.decode(json), c.assignment)
  end

  test "control operations and reports are role limited and assignment bound", c do
    worker = connect(c)
    q = query(c.assignment)
    result = outcome(q)

    for action <- [:cancel, :status] do
      message = {Atom.to_string(action), q}
      assert {:ok, "unavailable"} = Tether.call(data(c), message)
      refute_received ^action
      assert {:ok, ^result} = Tether.call(control(c), message)
      assert_receive ^action
    end

    assert {:ok, "unavailable"} = Tether.call(control(c), {"other", q})
    assert {:ok, "unavailable"} = Tether.call(control(c), {"status", Map.put(q, "extra", 1)})
    assert {:error, _} = Stream.open(control(c), {"turn", c.assignment})
    refute_received :admitted

    report = %{
      "schema_version" => 2,
      "identity" => @identity,
      "sequence" => 1,
      "reason" => "idle",
      "observed_at_ms" => now(),
      "valid_for_ms" => 5_000,
      "available" => true,
      "operator_resume" => false,
      "owner_resume" => false
    }

    assert :ok = Device.report(worker, report)
    assert_receive {:report, ^report}

    for bad <- [
          put_in(report["identity"]["fence"]["session_generation"], 3),
          Map.put(report, "unused", false)
        ] do
      assert {:error, :uncertain} = Device.report(worker, bad)
    end

    refute_received {:report, _}
  end

  test "stale identity, deadline and malformed metadata never reach admission", c do
    connect(c)
    original = c.assignment

    for invalid <- [
          put_in(original["identity"]["fence"]["device_boot_id"], "old"),
          put_in(original["identity"]["public_key_sha256"], String.duplicate("b", 64)),
          %{original | "max_output_tokens" => 8193},
          %{original | "deadline_ms" => now() + 600_000},
          %{original | "deadline_ms" => now() - 1},
          Map.put(original, "unsupported", %{})
        ] do
      assert {:error, {:refused, _}} = Stream.open(data(c), {"turn", invalid})
    end

    refute_received :admitted
  end

  test "admission failure and mismatched query results fail closed", c do
    connect(c,
      admit: fn _ -> {:error, :busy} end,
      reconcile: fn _, q -> {:ok, outcome(%{q | "attempt_id" => "other"})} end
    )

    assert {:error, {:refused, _}} = Stream.open(data(c), {"turn", c.assignment})
    assert {:ok, "unavailable"} = Tether.call(control(c), {"status", query(c.assignment)})
  end

  test "invalid headers, oversized chunks, wrong results and premature response abort", c do
    owner = self()

    connect(c,
      serve: fn a, io ->
        {:ok, input} = Device.read(io)
        if input != "early", do: :eof = Device.read(io)

        headers =
          if input == "header",
            do: [{"extra", "no"}],
            else: [{"content-type", "application/json"}]

        status = Device.status(io, 200, headers)

        result =
          case input do
            "early" -> status
            "header" -> status
            "large" -> Device.write(io, :binary.copy("y", 16_385))
            "excess" -> Device.write(io, "too long")
            "receipt" -> Device.finish(io, outcome(query(%{a | "owner_epoch" => 2})))
          end

        send(owner, {input, result})
      end
    )

    for input <- ~w(early header large excess receipt) do
      io = request(%{c | assignment: %{c.assignment | "max_response_bytes" => 2}}, input)
      assert_receive {^input, {:error, :uncertain}}, 2000

      case Stream.recv(io) do
        {:ok, <<1, 3::32, 200::16, 1>>} when input in ["large", "excess", "receipt"] ->
          assert {:error, _} = Stream.recv(io)

        {:error, _} ->
          :ok
      end
    end
  end

  test "pin and certificate name are both mandatory", c do
    for overrides <- [[server: "different"], [server_sha256: @digest]] do
      worker = start(c, overrides)

      eventual(fn ->
        links = :sys.get_state(worker).links

        Enum.all?(links, fn {_, link} ->
          match?({:ok, %{failed_dials: n}} when n > 0, Tether.info(link.peer))
        end)
      end)

      refute Device.ready?(worker)
      GenServer.stop(worker)
    end
  end

  test "disable, changed key or missing short lifetime prevent dialing", c do
    Process.flag(:trap_exit, true)
    key = Authority.issue(c.ca, "other", :client, days: 1)
    long = Authority.issue(c.ca, "long", :client, days: 7)
    r = c.options[:receipt]

    for overrides <- [
          [active?: fn -> false end],
          [host: "gateway"],
          [port: 0],
          [identity: fn -> key end],
          [
            identity: fn -> long end,
            receipt: %{r | "channel_sha256" => Authority.fingerprint(long.certificate)}
          ],
          [receipt: %{r | "expires_at_ms" => now()}],
          [receipt: %{r | "scopes" => ["admin"]}]
        ] do
      assert {:error, :unavailable} = Device.start_link(Keyword.merge(c.options, overrides))
    end

    assert [] == Tether.peers(c.listener)
  end

  test "new admission also requires a live control link", c do
    worker = connect(c)
    peer = data(c)
    Agent.update(c.controls, fn _ -> false end)
    Tether.kick(control(c))
    eventual(fn -> not Device.ready?(worker) end)
    assert peer == data(c)
    assert {:error, {:refused, _}} = Stream.open(peer, {"turn", c.assignment})
    refute_received :admitted
  end

  test "a new link cannot continue a prior response and withdrawal stops both lanes", c do
    {:ok, enabled} = Agent.start_link(fn -> true end)

    worker =
      connect(c,
        active?: fn -> Agent.get(enabled, & &1) end,
        serve: fn _, io -> Device.read(io) end
      )

    former = data(c)
    {:ok, io} = Stream.open(former, {"turn", c.assignment})
    Tether.kick(former)
    eventual(fn -> data(c) != former and Device.ready?(worker) end)
    assert {:error, _} = Stream.send(io, "late")
    assert {:ok, _} = Tether.call(control(c), {"status", query(c.assignment)})
    ref = Process.monitor(worker)
    Agent.update(enabled, fn _ -> false end)
    refute Device.ready?(worker)
    assert_receive {:DOWN, ^ref, :process, ^worker, :normal}, 4000
    eventual(fn -> Tether.peers(c.listener) == [] end)
  end

  test "digest binding uses the complete canonical assignment", c do
    a = c.assignment
    q = query(a)
    assert :ok = Wire.check_receipt(:status_query, q, a)

    assert {:error, :invalid_document} =
             Wire.check_receipt(:status_query, q, %{a | "owner_epoch" => 3})

    assert {:error, :invalid_document} =
             Wire.check_receipt(:outcome, outcome(q), %{a | "max_output_tokens" => 3})

    assert {:error, :invalid_document} = Wire.digest(Map.put(a, "unused", true))

    assert {:error, :invalid_document} =
             Wire.validate(:offer, %{Wire.offer() | "capabilities" => ["idle_v1"]})
  end
end
