Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.Control.RuntimeTest do
  use ExUnit.Case, async: false

  alias IxwayWorker.{Channel, Controller, Journal, JournalFixture}
  alias IxwayWorker.Attachment.{Plan, Recipe}
  alias IxwayWorker.Control.{Identity, Runtime, Runtime.Policy, Session}
  alias Tether.Authority

  @installation "11111111-1111-4111-8111-111111111111"
  @device "22222222-2222-4222-8222-222222222222"
  @digest String.duplicate("a", 64)
  @other String.duplicate("b", 64)
  @token Base.url_encode64(<<1::256>>, padding: false)
  @proof %{"challenge" => @token, "request_sha256" => @digest}

  defmodule Host do
    @behaviour IxwayWorker.Control.Runtime.Host
    def fetch(key), do: Agent.get(__MODULE__, &Map.get(&1, key))
    def put(key, value), do: Agent.update(__MODULE__, &Map.put(&1, key, value))

    @impl true
    def provision, do: {:ok, fetch(:opts)}

    @impl true
    def review(receipt, op, ctx), do: fetch(:decision).(receipt, op, ctx)

    @impl true
    def custody?(receipt, id, epoch, inventory, head),
      do: fetch(:witness) === {receipt, id, epoch, inventory, head}
  end

  defmodule Backend do
    def start(site), do: Runtime.start_for_test(site, Host)
    defdelegate public_key(h), to: Runtime
    defdelegate certification(h, challenge, digest), to: Runtime
    defdelegate install(h, der), to: Runtime
    defdelegate accept(h, receipt), to: Runtime
    defdelegate operation(h, action, input), to: Runtime
    defdelegate current?(h, receipt), to: Runtime
    defdelegate stop(h), to: Runtime
  end

  setup do
    ctx = JournalFixture.fixture()
    {:ok, head} = Journal.inspect_head(ctx.directory)
    ca = Authority.new("fixture", days: 1)

    site = [
      host: {127, 0, 0, 1},
      port: 1,
      server: "fixture",
      server_sha256: @other,
      root: ca.certificate,
      installation_id: @installation,
      device_id: @device,
      public_key_sha256: @digest
    ]

    options = [
      channel: Keyword.put(site, :current?, fn r -> r === Host.fetch(:session) end),
      consent?: fn -> Host.fetch(:consent) end,
      journal_dir: ctx.directory,
      checkpoint: fn -> Host.fetch(:checkpoint) end,
      publish: fn _ -> {:error, :unconfirmed} end,
      verify: fn _, _ -> {:error, :unconfirmed} end,
      confirm: fn _, _ -> :unknown end,
      current: fn id, epoch ->
        if Host.fetch(:deployment) === {id, epoch}, do: :ok, else: {:error, :missing_signal}
      end,
      authorize: fn _ -> {:error, :not_authorized} end,
      check: fn -> Host.fetch(:facts) end,
      drained?: fn -> false end
    ]

    state = %{opts: options, consent: true, checkpoint: {:ok, head}}
    Process.register(start_supervised!({Agent, fn -> state end}), Host)
    Map.merge(ctx, %{ca: ca, site: site, head: head, cfg: Map.new(options)})
  end

  defp prepared(c) do
    site =
      c.site
      |> Map.new(fn {k, v} -> {Atom.to_string(k), v} end)
      |> Map.delete("host")
      |> Map.put("ip", [127, 0, 0, 1])
      |> Map.update!("root", &Base.url_encode64(&1, padding: false))

    s = %{Session.new() | backend: Backend}
    assert {:ok, %{"runtime" => true}, s} = Session.handle(s, "hello", %{})
    assert {:ok, %{"point" => key}, s} = Session.handle(s, "prepare", site)
    {s, Base.url_decode64!(key, padding: false)}
  end

  defp installed(c) do
    {s, key} = prepared(c)
    {:ok, %{"signature" => _}, s} = Session.handle(s, "certification", @proof)
    der = Authority.certify(c.ca, "test", key, :client, days: 1)
    body = %{"certificate" => Base.url_encode64(der, padding: false)}
    {:ok, %{"channel_sha256" => leaf}, s} = Session.handle(s, "install", body)
    {s, receipt(c, leaf)}
  end

  defp receipt(c, leaf) do
    %{
      "schema_version" => 1,
      "channel_sha256" => leaf,
      "public_key_sha256" => @digest,
      "expires_at_ms" => System.system_time(:millisecond) + 60_000,
      "scopes" => ~w(inventory:write desired:read),
      "fence" => %{
        identity(c)["fence"]
        | "runtime_id" => nil,
          "runtime_boot_id" => nil,
          "desired_generation" => 0
      }
    }
  end

  defp identity(c) do
    c.assignment["identity"]
    |> put_in(["fence", "installation_id"], @installation)
    |> put_in(["fence", "device_id"], @device)
    |> Map.put("resource_id", "mac-" <> @device)
    |> Map.put("revision_sha256", Recipe.pins().revision_sha256)
  end

  defp active(c) do
    {s, r} = installed(c)
    Host.put(:session, r)
    assert {:ok, %{"current" => true}, s} = Session.handle(s, "session", %{"receipt" => r})
    s
  end

  test "default build has no serving authority or configurable site", c do
    assert %Session{backend: Identity} = Session.new()
    assert {:error, :disabled} = Runtime.start(c.site)
    assert {:error, :disabled} = Runtime.start([host: Host] ++ c.site)

    for {key, _} <- c.site do
      assert {:error, :refused} = Backend.start(Keyword.replace!(c.site, key, nil))
    end

    for opts <- [
          [host: c.site[:host]],
          [current?: fn _ -> true end],
          [engine: Host],
          [consent?: true],
          [journal_dir: c.directory],
          [port: 1.0]
        ] do
      assert {:error, :refused} = Backend.start(opts ++ c.site)
    end

    assert [] == DynamicSupervisor.which_children(IxwayWorker.Supervisor)
  end

  test "a matching site cannot repair missing consent or an unacknowledged journal", c do
    Host.put(:consent, false)
    assert {:error, :refused} = Backend.start(c.site)
    Host.put(:consent, true)
    Host.put(:checkpoint, {:ok, %{c.head | sequence: c.head.sequence + 1}})
    assert {:error, :refused} = Backend.start(c.site)
    assert {:ok, c.head} == Journal.inspect_head(c.directory)
  end

  test "one proof, one certified leaf, no authority from the pipe", c do
    {s, key} = prepared(c)
    h = s.handle
    der = Authority.certify(c.ca, "test", key, :client, days: 1)
    assert {:error, :refused} = Runtime.install(h, der)
    assert {:error, :refused} = Runtime.certification(h, "short", @digest)
    assert {:ok, sig} = Runtime.certification(h, @token, @digest)

    message =
      Enum.join(
        ["ixway.channel-proof.v1", @installation, @device, @digest, @token, @digest],
        "\n"
      )

    assert :crypto.verify(:ecdsa, :sha256, message, sig, [key, :secp256r1])
    assert {:ok, _} = Runtime.certification(h, @token, @digest)
    assert {:error, :refused} = Runtime.certification(h, @token, @other)
    assert {:error, :refused} = Task.async(fn -> Runtime.install(h, der) end) |> Task.await()
    assert {:ok, leaf} = Runtime.install(h, der)
    assert {:error, :invalid_state} = Controller.certification(h.worker, @token, @digest)
    assert {:error, :refused} = Runtime.install(h, der)
    assert {:error, :refused} = Runtime.accept(h, receipt(c, leaf))
    assert :ok = Session.close(s)
  end

  test "even a committed receipt must match the exact enrolled key, site, leaf and expiry", c do
    {s, r} = installed(c)

    for other <- [
          Map.put(r, "channel_sha256", @other),
          Map.put(r, "public_key_sha256", @other),
          put_in(r, ["fence", "installation_id"], @device),
          put_in(r, ["fence", "device_id"], @installation),
          Map.put(r, "expires_at_ms", 1),
          Map.update!(r, "expires_at_ms", &(&1 + 845_000)),
          Map.put(r, "grant", true)
        ] do
      Host.put(:session, other)
      assert {:error, :refused} = Runtime.accept(s.handle, other)
    end

    Session.close(s)
  end

  test "an accepted receipt keeps an undialed key past setup for the idle wait only", c do
    {s, receipt, channel, clock, mono} = long_session(c)
    worker = s.handle.worker
    assert {:ok, %{"current" => true}, s} = Session.handle(s, "session", %{"receipt" => receipt})

    deadline = :sys.get_state(channel).deadline
    assert deadline == mono + 900_000

    for second <- [299, 301, 599, 600, 899] do
      advance(clock, second)
      send(channel, :check)
      assert {:error, :invalid_state} = Channel.link(channel)
      assert Session.open?(s)

      assert {:ok, %{connected?: false, available?: false, fresh?: false}} =
               Controller.status(worker)

      assert [] == :ets.lookup(worker.table, :binding)
      assert :sys.get_state(channel).deadline == deadline
    end

    assert {:error, :refused} = Runtime.accept(s.handle, receipt)
    assert {:error, :invalid_state} = Controller.accept(worker, receipt)
    advance(clock, 900)
    refute Session.open?(s)
    assert :ok = Session.close(s)
  end

  test "the session owner must accept while the independent checkpoint still matches", c do
    {s, receipt} = installed(c)
    worker = s.handle.worker
    Host.put(:session, receipt)

    assert {:error, :invalid_state} =
             Task.async(fn -> Controller.accept(worker, receipt) end) |> Task.await()

    Host.put(:checkpoint, {:ok, %{c.head | sequence: c.head.sequence + 1}})
    assert :error = Session.handle(s, "session", %{"receipt" => receipt})
    Host.put(:checkpoint, {:ok, c.head})
    refute Runtime.current?(s.handle, receipt)
    assert {:error, :refused} = Runtime.accept(s.handle, receipt)
    assert :ok = Session.close(s)
    assert Journal.inspect_head(c.directory) == {:ok, c.head}
  end

  test "a queued status-only dial cannot use the proposed session during acceptance", c do
    {s, receipt} = installed(c)
    h = s.handle
    pid = h.worker.pid
    Host.put(:session, receipt)

    # Put the normal status-only request ahead of the owner's accept call.
    # Resume the mailbox once the proposal is visible to channel callbacks.
    :ok = :sys.suspend(pid)
    request = :gen_server.send_request(pid, {:connect, receipt, identity(c), 1, true})

    ready =
      Task.async(fn ->
        try do
          JournalFixture.wait(fn ->
            match?([{:context, %{phase: :accepting}}], :ets.lookup(h.table, :context))
          end)

          refute Runtime.current?(h, receipt)
        after
          :sys.resume(pid)
        end
      end)

    assert {:ok, _, s} = Session.handle(s, "session", %{"receipt" => receipt})
    Task.await(ready)
    assert {:reply, {:error, :invalid_binding}} = :gen_server.wait_response(request, 1_000)
    assert [] == :ets.lookup(h.worker.table, :binding)
    assert Session.open?(s)
    assert :ok = Session.close(s)
  end

  test "an undialed session cannot become a reconciliation link or survive withdrawal", c do
    for loss <- [:missing, :changed, :offline, :revoked, :closed] do
      s = active(c)
      worker = s.handle.worker
      channel = :sys.get_state(worker.pid).channel
      watch = Process.monitor(channel)

      assert {:error, :invalid_binding} =
               Controller.connect_status(worker, s.receipt, identity(c), 1)

      assert [] == :ets.lookup(worker.table, :binding)

      case loss do
        :missing -> Host.put(:checkpoint, {:error, :missing})
        :changed -> Host.put(:checkpoint, {:ok, %{c.head | sequence: c.head.sequence + 1}})
        :closed -> assert :ok = Channel.close(channel)
        reason -> assert :ok = Controller.withdraw(worker, reason)
      end

      refute Session.open?(s)
      Host.put(:checkpoint, {:ok, c.head})
      refute Session.open?(s)
      assert_receive {:DOWN, ^watch, :process, ^channel, :normal}, 1_000
      assert :ok = Session.close(s)
    end

    assert Journal.inspect_head(c.directory) == {:ok, c.head}
  end

  test "a late receipt cannot rescue an installed key after setup", c do
    {s, receipt, _, clock, _} = long_session(c)
    advance(clock, 300)
    assert :error = Session.handle(s, "session", %{"receipt" => receipt})
    refute Runtime.current?(s.handle, receipt)
    assert :ok = Session.close(s)
  end

  test "neither a stalled wall clock nor a stalled monotonic clock can prolong an idle session",
       c do
    for index <- [1, 2] do
      {s, receipt, _, clock, _} = long_session(c)
      assert {:ok, _, s} = Session.handle(s, "session", %{"receipt" => receipt})
      :atomics.put(clock, index, 900_000)
      refute Session.open?(s)
      assert :ok = Session.close(s)
    end
  end

  test "observed wall rollback retires the idle session even above its start time", c do
    {s, receipt, _, clock, _} = long_session(c)
    assert {:ok, _, s} = Session.handle(s, "session", %{"receipt" => receipt})
    advance(clock, 600)
    assert Session.open?(s)
    :atomics.put(clock, 2, 599_999)
    refute Session.open?(s)
    advance(clock, 601)
    refute Session.open?(s)
    assert :ok = Session.close(s)
  end

  # Advance only this channel's clock. No global time changes or real idle wait.
  defp long_session(c) do
    {s, initial} = installed(c)
    channel = :sys.get_state(s.handle.worker.pid).channel
    elapsed = :atomics.new(2, [])
    wall = System.system_time(:millisecond)
    mono = System.monotonic_time(:millisecond)
    clock = fn -> {mono + :atomics.get(elapsed, 1), wall + :atomics.get(elapsed, 2)} end
    :sys.replace_state(channel, &Map.put(&1, :clock, clock))
    receipt = %{initial | "expires_at_ms" => wall + 900_000}
    Host.put(:session, receipt)
    {s, receipt, channel, elapsed, mono}
  end

  defp advance(clock, second) do
    :atomics.put(clock, 1, :timer.seconds(second))
    :atomics.put(clock, 2, :timer.seconds(second))
  end

  test "active session stays closed to work, can withdraw and stops on a new committed boot", c do
    s = active(c)
    for op <- ["pause", "drain"], do: assert({:ok, %{}, ^s} = Session.handle(s, op, %{}))
    assert {:ok, status, ^s} = Session.handle(s, "status", %{})
    assert status == %{"current" => true, "runtime" => true}
    assert {:ok, %{available?: false, connected?: false}} = Controller.status(s.handle.worker)
    assert {:error, :refused} = Runtime.accept(s.handle, s.receipt)
    refute inspect(s.handle) =~ @digest
    refute inspect(s.handle) =~ c.directory
    Host.put(:session, put_in(s.receipt, ["fence", "device_boot_id"], "another"))
    refute Session.open?(s)
    Host.put(:session, s.receipt)
    refute Session.open?(s)
    assert :error = Session.handle(s, "resume", %{})
    Session.close(s)
  end

  test "no externally selected options, authority, runtime commands or out-of-order activity",
       c do
    test = self()
    Host.put(:decision, fn _, _, _ -> send(test, :reviewed) end)

    for {op, body} <- [
          {"inventory", %{}},
          {"preview", %{"stage" => "here"}},
          {"apply", %{"plan_sha256" => @digest}},
          {"load", %{"plan_sha256" => @digest}},
          {"doctor", %{}},
          {"bind", %{}},
          {"sample", %{}},
          {"resume", %{}},
          {"pause", %{"now" => true}},
          {"drain", %{"path" => "there"}},
          {"resume", %{"mode" => "manual"}},
          {"other", %{}}
        ] do
      s = active(c)
      assert {:error, :refused} = Runtime.operation(s.handle, op, body)
      refute Session.open?(s)
      Session.close(s)
    end

    refute_received :reviewed
  end

  test "preview passes only locally observed context and preserves a missing stage", c do
    test = self()
    s = active(c)
    settings = plan(c)

    Host.put(:decision, fn r, :preview, ctx ->
      send(test, {r, ctx})
      {:ok, settings}
    end)

    assert :error = Session.handle(s, "preview", %{})
    assert_receive {receipt, ctx}
    assert receipt == s.receipt and ctx == %{phase: :active}
    refute File.exists?(settings[:directory])
    Session.close(s)
  end

  test "a malformed local review cannot act as a completed controller operation", c do
    s = active(c)
    Host.put(:decision, fn _, _, _ -> {:ok, %{"extra" => true}, %{phase: :active}} end)
    assert :error = Session.handle(s, "preview", %{})
    refute Session.open?(s)
    Session.close(s)
  end

  test "revoked consent cannot be restored on this key", c do
    s = active(c)
    Host.put(:consent, false)
    refute Session.open?(s)
    Host.put(:consent, true)
    refute Session.open?(s)
    Session.close(s)
  end

  test "independent stop latches withdrawal during a blocked review", c do
    {owner, h} = blocked(c)
    assert :ok = Runtime.stop(h)
    refute Runtime.current?(h, Host.fetch(:session))
    send(owner, :release)
    assert_receive {:review_finished, :error}, 1_000
    assert {:ok, c.head} == Journal.inspect_head(c.directory)
  end

  test "EOF terminates the blocked owner and denies work even before the controller runs", c do
    {owner, h} = blocked(c)
    watch = Process.monitor(h.worker.pid)
    :ok = :sys.suspend(h.worker.pid)

    try do
      reader = Process.monitor(owner)
      Process.exit(owner, :kill)
      assert_receive {:DOWN, ^reader, :process, ^owner, :killed}, 1_000
      assert Process.alive?(h.worker.pid)
      refute Runtime.current?(h, Host.fetch(:session))
    after
      :sys.resume(h.worker.pid)
    end

    assert_receive {:DOWN, ^watch, :process, _, :normal}, 2_000
    assert {:ok, c.head} == Journal.inspect_head(c.directory)
  end

  defp blocked(c) do
    parent = self()

    Host.put(:decision, fn _, :preview, _ ->
      send(parent, :blocked)

      receive do
        :release -> {:ok, plan(c)}
      after
        3_000 -> {:error, :timeout}
      end
    end)

    pid =
      spawn(fn ->
        s = active(c)
        send(parent, {:owner, self(), s.handle})
        send(parent, {:review_finished, Session.handle(s, "preview", %{})})
        Session.close(s)
      end)

    assert_receive {:owner, ^pid, handle}, 2_000
    assert_receive :blocked, 1_000
    {pid, handle}
  end

  defp plan(c) do
    template =
      identity(c) |> put_in(["fence", "runtime_boot_id"], nil) |> Map.put("evidence_sha256", nil)

    [
      stage: c.directory <> "-absent",
      directory: c.directory <> "-runtime",
      port: 12345,
      helper: c.directory <> "-helper",
      helper_sha256: @other,
      inventory_sha256: @digest,
      identity: template,
      owner_epoch: 1
    ]
  end

  test "separate approvals bind the exact plan, inventory, evidence template and observed boot",
       c do
    r = receipt(c, @digest)
    opts = plan(c)
    assert Policy.template?(opts, r)

    for changed <- [
          put_in(r, ["fence", "session_generation"], 2),
          put_in(r, ["fence", "device_boot_id"], "stale"),
          put_in(r, ["fence", "enrollment_generation"], 2)
        ] do
      refute Policy.template?(opts, changed)
    end

    refute Policy.template?(Keyword.put(opts, :owner_epoch, 1.0), r)
    plan = Plan.describe(Map.new(opts))
    id = identity(c)

    ctx = %{
      owner_epoch: 1,
      inventory_sha256: @digest,
      template: plan.identity,
      plan_sha256: plan.sha256,
      runtime_boot_id: id["fence"]["runtime_boot_id"],
      approvals: plan.approvals
    }

    assert Policy.approved?(ctx, :apply, Map.take(ctx, [:plan_sha256, :approvals]))

    refute Policy.approved?(ctx, :apply, %{
             plan_sha256: plan.sha256,
             approvals: tl(plan.approvals)
           })

    refute Policy.approved?(ctx, :load, %{plan_sha256: @other})
    refute Policy.approved?(ctx, :load, %{plan_sha256: plan.sha256, approvals: plan.approvals})

    decision =
      ctx |> Map.take([:plan_sha256, :owner_epoch, :inventory_sha256]) |> Map.put(:identity, id)

    assert Policy.binding?(ctx, decision, r)

    for change <- [
          %{owner_epoch: 2},
          %{plan_sha256: @other},
          %{inventory_sha256: @other},
          %{identity: put_in(id, ["fence", "runtime_boot_id"], "old")},
          %{identity: Map.put(id, "policy_sha256", @other)},
          %{extra: true}
        ] do
      refute Policy.binding?(ctx, Map.merge(decision, change), r)
    end
  end

  test "a matching deployment still needs current inventory and an independent checkpoint witness",
       c do
    id = identity(c)
    r = receipt(c, @other)
    ctx = %{identity: id, owner_epoch: 1, resident_bytes: 200, inventory_sha256: @digest}

    facts = %{
      eligible: true,
      normal_pressure: true,
      inventory_sha256: @digest,
      observed_at_ms: System.system_time(:millisecond),
      observed_mono_ms: System.monotonic_time(:millisecond),
      memory_limit_bytes: 2_000_000_000,
      storage_limit_bytes: 2_000_000_000,
      disk_free_bytes: 2_000_000_000
    }

    Host.put(:deployment, {id, 1})
    Host.put(:facts, {:ok, facts})
    refute Policy.witnessed?(Host, c.cfg, r, ctx)
    Host.put(:witness, {r, id, 1, @digest, c.head})
    assert Policy.witnessed?(Host, c.cfg, r, ctx)
    refute Policy.witnessed?(Host, c.cfg, r, %{ctx | owner_epoch: 2})
    Host.put(:deployment, {Map.put(id, "evidence_sha256", @digest), 1})
    refute Policy.witnessed?(Host, c.cfg, r, ctx)
    Host.put(:deployment, {id, 1})
    Host.put(:checkpoint, {:ok, %{c.head | sequence: c.head.sequence + 1}})
    refute Policy.witnessed?(Host, c.cfg, r, ctx)
    Host.put(:checkpoint, {:ok, c.head})

    for bad <- [
          %{inventory_sha256: @other},
          %{normal_pressure: false},
          %{observed_at_ms: 1},
          %{observed_mono_ms: facts.observed_mono_ms - 16_000},
          %{eligible: false}
        ] do
      Host.put(:facts, {:ok, Map.merge(facts, bad)})
      refute Policy.witnessed?(Host, c.cfg, r, ctx)
    end
  end
end
