Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.ControllerTest do
  use ExUnit.Case, async: false

  alias IxwayWorker.{Controller, Journal, JournalFixture}
  alias IxwayWorker.Attachment.Recipe
  alias Tether.Authority

  @installation "11111111-1111-4111-8111-111111111111"
  @device "22222222-2222-4222-8222-222222222222"
  @fp String.duplicate("a", 64)

  setup do
    ctx = JournalFixture.fixture()
    {:ok, head} = Journal.inspect_head(ctx.directory)
    ca = Authority.new("fixture", days: 1)
    latch = :atomics.new(1, [])
    :atomics.put(latch, 1, 1)

    bind = [
      host: {127, 0, 0, 1},
      port: 1,
      server: "fixture",
      server_sha256: @fp,
      root: ca.certificate,
      installation_id: @installation,
      device_id: @device,
      public_key_sha256: @fp,
      current?: fn _ -> false end
    ]

    options = [
      channel: bind,
      journal_dir: ctx.directory,
      consent?: fn -> :atomics.get(latch, 1) == 1 end,
      checkpoint: fn -> {:ok, head} end,
      publish: fn _ -> {:error, :no_witness} end,
      verify: fn _, _ -> {:error, :unconfirmed} end,
      confirm: fn _, _ -> :unknown end,
      current: fn _, _ -> {:error, :missing_signal} end,
      authorize: fn _ -> {:error, :not_authorized} end,
      check: fn -> {:error, :ineligible} end,
      drained?: fn -> false end
    ]

    Map.merge(ctx, %{options: options, ca: ca, latch: latch, head: head})
  end

  defp start(c) do
    assert {:ok, worker} = Controller.start(c.options)
    on_exit(fn -> Controller.stop(worker) end)
    worker
  end

  defp cert(c, worker) do
    assert {:ok, <<4, _::binary-size(64)>> = key} = Controller.public_key(worker)
    leaf = Authority.certify(c.ca, "test", key, :client, days: 1)
    assert {:ok, hash} = Controller.install(worker, leaf)
    assert hash == Authority.fingerprint(leaf)
    key
  end

  test "startup has no controllers, custody, serving identity or distribution" do
    assert [] == DynamicSupervisor.which_children(IxwayWorker.Supervisor)
    assert :nocookie == Node.get_cookie()
    refute Node.alive?()
  end

  test "no defaults, unreviewed options, bypass modules or duplicate settings", c do
    for opts <- [
          [],
          Keyword.delete(c.options, :verify),
          Keyword.delete(c.options, :authorize),
          Keyword.put(c.options, :authorize, __MODULE__),
          [engine: __MODULE__] ++ c.options,
          [consent?: fn -> true end] ++ c.options,
          Keyword.put(c.options, :channel, Keyword.put(c.options[:channel], :extra, 1))
        ] do
      assert {:error, _} = Controller.start(opts)
    end

    assert {:error, :not_supervised} = Controller.start_link({self(), %{}})
    assert [] == DynamicSupervisor.which_children(IxwayWorker.Supervisor)
  end

  test "explicit consent, independent witness and prior initialization are mandatory", c do
    for test <- [fn -> false end, fn -> :ok end, fn -> raise "unavailable" end] do
      assert {:error, :consent_required} =
               Controller.start(Keyword.put(c.options, :consent?, test))
    end

    for checkpoint <- [
          fn -> :ok end,
          fn -> throw(:failure) end,
          fn -> {:ok, %{c.head | sequence: c.head.sequence + 1}} end
        ] do
      assert {:error, :checkpoint_mismatch} =
               Controller.start(Keyword.put(c.options, :checkpoint, checkpoint))
    end

    missing = c.directory <> ".absent"
    assert {:error, _} = Controller.start(Keyword.put(c.options, :journal_dir, missing))
    refute File.exists?(missing)
    worker = start(c)
    assert {:ok, []} == Controller.holds(worker)
    assert {:ok, c.head} == Journal.inspect_head(c.directory)
  end

  test "one physical owner, one session, replacement keys, no status leaks", c do
    worker = start(c)
    assert {:error, :already_started} = Controller.start(c.options)

    assert {:error, :writer_unavailable} =
             Task.await(
               Task.async(fn ->
                 Process.flag(:trap_exit, true)
                 Journal.start_link(directory: c.directory)
               end)
             )

    assert {:error, :untrusted_leaf} = Controller.install(worker, "untrusted")
    key = cert(c, worker)
    assert {:error, _} = Controller.install(worker, "changed")

    assert {:ok, %{available?: false, held?: false, fresh?: false, connected?: false} = status} =
             Controller.status(worker)

    for secret <- [@fp, @device, c.directory, "PID", "Reference"] do
      refute inspect({status, worker}) =~ secret
    end

    assert {:error, :unsupported_reason} = Controller.withdraw(worker, :untrusted)
    assert :ok = Controller.withdraw(worker, :paused)
    assert :ok = Controller.stop(worker)
    assert {:error, _} = Controller.public_key(worker)
    worker = start(c)
    refute cert(c, worker) == key
  end

  test "invalid template or local settings cannot create an engine", c do
    worker = start(c)
    cert(c, worker)

    template =
      c.assignment["identity"]
      |> put_in(["fence", "runtime_boot_id"], nil)
      |> Map.put("evidence_sha256", nil)
      |> Map.put("revision_sha256", Recipe.pins().revision_sha256)

    assert Recipe.template?(template)

    opts = [
      stage: "untrusted",
      directory: "test",
      helper: "none",
      helper_sha256: @fp,
      port: 11434,
      identity: template,
      owner_epoch: 1,
      inventory_sha256: @fp
    ]

    for settings <- [opts, [check: fn -> :ok end] ++ opts, [engine: :test] ++ opts] do
      assert {:error, :invalid_plan} = Controller.preview(worker, settings)
    end

    assert {:error, :invalid_state} = Controller.apply_plan(worker, @fp, [])
    assert {:error, :invalid_state} = Controller.load(worker, @fp)
    assert {:error, :invalid_state} = Controller.doctor(worker)
    assert {:error, :invalid_binding} = Controller.connect(worker, %{}, %{}, 1)
    assert {:error, :invalid_binding} = Controller.connect_status(worker, %{}, %{}, 1)
    assert {:error, :invalid_state} = Controller.report(worker, %{}, :manual)
  end

  test "consent loss permanently retires the key but preserves reconciliation", c do
    worker = start(c)
    cert(c, worker)
    :atomics.put(c.latch, 1, 0)
    assert {:error, :withdrawn} = Controller.public_key(worker)
    :atomics.put(c.latch, 1, 1)
    assert {:error, :withdrawn} = Controller.public_key(worker)
    assert {:ok, []} == Controller.holds(worker)
    assert {:error, :invalid_document} = Controller.verify(worker, %{}, "none")
  end

  test "losing the local coordinator never restarts a controller or resets its journal", c do
    test = self()

    owner =
      spawn(fn ->
        {:ok, worker} = Controller.start(c.options)
        send(test, {:worker, worker})

        receive do
          :done -> :ok
        end
      end)

    assert_receive {:worker, worker}, 1000
    watch = Process.monitor(worker.pid)
    send(owner, :done)
    assert_receive {:DOWN, ^watch, :process, _, :normal}, 2000
    assert [] == DynamicSupervisor.which_children(IxwayWorker.Supervisor)
    assert {:ok, c.head} == Journal.inspect_head(c.directory)
    assert {:ok, []} == Controller.holds(start(c))
  end

  defmodule StatusEndpoint do
    @moduledoc false
    @behaviour Tether.Handler

    @impl true
    def handle_call("bind", %{assigns: {tag, _}}), do: {"ready", tag}

    def handle_call({"availability", {tag, _}, %{"available" => false}}, %{assigns: {tag, owner}}) do
      send(owner, {:receiving, self()})

      receive do
        :finish -> "recorded"
      after
        2000 -> "refused"
      end
    end

    def handle_call(_, _), do: "refused"
  end

  defp status_pair(c) do
    parent = self()
    gateway = Authority.issue(c.ca, "gateway", :server, days: 1)

    listener =
      start_supervised!(
        {Tether.Listener,
         [
           ip: {127, 0, 0, 1},
           port: 0,
           protocol: "ixway.inference-device",
           versions: [2],
           transport: :tls,
           identity: fn -> gateway end,
           hello: %{
             "installation_id" => @installation,
             "offer" => IxwayWorker.Transport.Wire.offer()
           },
           authenticate: fn %{"role" => role, "receipt" => receipt}, %{certificate: der} ->
             if receipt["channel_sha256"] == Authority.fingerprint(der),
               do: {:ok, role, {:crypto.strong_rand_bytes(16), parent}},
               else: {:error, :refused}
           end,
           handler: StatusEndpoint
         ]}
      )

    bind =
      Keyword.merge(c.options[:channel],
        port: Tether.address(listener),
        server: "gateway",
        server_sha256: Authority.fingerprint(gateway.certificate),
        current?: fn _ -> true end
      )

    worker = start(%{c | options: Keyword.put(c.options, :channel, bind)})
    {:ok, point} = Controller.public_key(worker)
    leaf = Authority.certify(c.ca, "status", point, :client, days: 1)
    {:ok, pin} = Controller.install(worker, leaf)

    id =
      c.assignment["identity"]
      |> put_in(["fence", "installation_id"], @installation)
      |> put_in(["fence", "device_id"], @device)
      |> Map.put("resource_id", "mac-" <> @device)
      |> Map.put("revision_sha256", Recipe.pins().revision_sha256)

    receipt = %{
      "schema_version" => 1,
      "channel_sha256" => pin,
      "public_key_sha256" => @fp,
      "expires_at_ms" => System.system_time(:millisecond) + 60_000,
      "scopes" => ~w(inventory:write desired:read),
      "fence" => %{
        id["fence"]
        | "runtime_id" => nil,
          "runtime_boot_id" => nil,
          "desired_generation" => 0
      }
    }

    assert {:error, :invalid_binding} = Controller.connect(worker, receipt, id, 1)

    assert {:error, _} =
             Controller.connect_status(worker, %{receipt | "channel_sha256" => @fp}, id, 1)

    assert :ok = Controller.connect_status(worker, receipt, id, 1)
    assert {:error, :invalid_state} = Controller.connect(worker, receipt, id, 1)
    wait_for_pair(worker, 200)
    %{worker: worker, identity: id}
  end

  defp wait_for_pair(_, 0), do: flunk("status channel did not become ready")

  defp wait_for_pair(worker, n) do
    case Controller.status(worker) do
      {:ok, %{connected?: true}} ->
        :ok

      _ ->
        Process.sleep(10)
        wait_for_pair(worker, n - 1)
    end
  end

  test "a control-only session stays closed while a gateway acknowledgement is outstanding", c do
    %{worker: worker, identity: id} = status_pair(c)

    assert {:ok, %{status_only?: true, fresh?: false, available?: false}} =
             Controller.status(worker)

    report = %{
      "schema_version" => 2,
      "identity" => id,
      "available" => true,
      "reason" => "idle",
      "observed_at_ms" => System.system_time(:millisecond),
      "sequence" => 1,
      "valid_for_ms" => 4_000,
      "owner_resume" => true,
      "operator_resume" => true
    }

    for mode <- [:manual, :automatic, :sample] do
      assert {:error, :status_only} = Controller.report(worker, report, mode)
    end

    denied = %{report | "available" => false, "reason" => "paused", "sequence" => 2}
    waiting = Task.async(fn -> Controller.report(worker, denied, :sample) end)
    assert_receive {:receiving, handler}, 2_000
    assert :ok = Controller.withdraw(worker, :paused)
    assert Task.yield(waiting, 0) == nil
    send(handler, :finish)
    assert :ok = Task.await(waiting)

    assert {:ok, %{status_only?: true, fresh?: false, available?: false}} =
             Controller.status(worker)

    assert {:error, _} = Controller.report(worker, denied, :sample)
    refute_receive {:receiving, _}, 20
    assert :ok = Controller.withdraw(worker, :revoked)
    assert {:error, :withdrawn} = Controller.report(worker, report, :manual)
    assert {:ok, []} == Controller.holds(worker)
    assert :ok = Controller.stop(worker)
  end
end
