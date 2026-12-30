Code.require_file("journal_helper.exs", __DIR__)
Code.require_file("bridge_helper.exs", __DIR__)

defmodule IxwayWorker.Control.HostTest do
  use ExUnit.Case, async: false

  alias IxwayWorker.{Controller, Journal, JournalFixture}
  alias IxwayWorker.Attachment.{Plan, Recipe}
  alias IxwayWorker.Control.{Identity, Runtime, Session}
  alias IxwayWorker.Control.Runtime.{Decision, Host, Input, Policy, Release}
  alias IxwayWorker.Transport.Wire
  alias Tether.Authority

  @pin Recipe.pins()
  @device "22222222-2222-4222-8222-222222222222"
  @installation "11111111-1111-4111-8111-111111111111"
  @inventory String.duplicate("1", 64)
  @owner String.duplicate("2", 64)
  @other String.duplicate("3", 64)
  @denied {:error, :refused}
  @unauthorized {:error, :not_authorized}

  # Independent synthetic decisions for this process only. No file,
  # endpoint, machine reading or production source can select this fixture.
  defmodule Local do
    @behaviour IxwayWorker.Control.Runtime.Source
    def get(key), do: Agent.get(__MODULE__, &Map.get(&1, key))
    def put(key, value), do: Agent.update(__MODULE__, &Map.put(&1, key, value))
    def change(key, fields), do: put(key, update_in(get(key).value, &Map.merge(&1, fields)))

    @impl true
    def profile, do: {:ok, get(:profile)}

    @impl true
    def read(key) when key in [:checkpoint, :custody], do: raise("split witness read")

    def read(key) do
      case get(key) do
        nil ->
          {:error, :unavailable}

        {:blocked, pid} ->
          send(pid, {:waiting, self()})
          Process.sleep(:infinity)

        :unavailable ->
          raise "unavailable"

        record ->
          {:ok, record}
      end
    end

    @impl true
    def witness do
      Agent.get(__MODULE__, fn state ->
        if observer = state[:observer], do: send(observer, :witness_read)
        Map.get(state, :snapshot, {:ok, Map.take(state, [:checkpoint, :custody])})
      end)
    end

    @impl true
    def publish(previous, next) do
      Agent.get_and_update(__MODULE__, fn state ->
        cond do
          state.checkpoint.value != previous ->
            {{:error, :conflict}, state}

          state.mode == :lost ->
            {{:error, :timeout}, state}

          state.mode == :uncommitted ->
            {{:ok, next}, state}

          state.mode == :partial ->
            advanced = put_in(state.checkpoint.value, next)
            {{:ok, next}, Map.put(advanced, :snapshot, {:ok, Map.take(advanced, [:checkpoint])})}

          state.mode == :together ->
            advanced = put_in(state.checkpoint.value, next)
            {{:ok, next}, put_in(advanced.custody.value.checkpoint, next)}

          true ->
            {{:ok, next}, put_in(state.checkpoint.value, next)}
        end
      end)
    end
  end

  defmodule SplitSource do
    defdelegate profile(), to: Local
    defdelegate read(key), to: Local
    defdelegate publish(previous, next), to: Local
  end

  setup do
    fixture = JournalFixture.fixture()
    {:ok, head} = Journal.inspect_head(fixture.directory)
    ca = Authority.new("temporary", days: 1)
    profile = profile(fixture.directory, ca)

    id =
      fixture.assignment["identity"]
      |> put_in(["fence", "installation_id"], @installation)
      |> put_in(["fence", "device_id"], @device)
      |> Map.put("resource_id", "mac-" <> @device)
      |> Map.put("revision_sha256", @pin.revision_sha256)

    receipt = %{
      "schema_version" => 1,
      "channel_sha256" => @other,
      "public_key_sha256" => id["public_key_sha256"],
      "expires_at_ms" => now() + 60_000,
      "scopes" => ~w(inventory:write desired:read),
      "fence" => %{
        id["fence"]
        | "runtime_id" => nil,
          "runtime_boot_id" => nil,
          "desired_generation" => 0
      }
    }

    task = %{
      fixture.assignment
      | "identity" => id,
        "deadline_ms" => now() + 12_000,
        "max_request_bytes" => 512,
        "max_response_bytes" => 32_768,
        "max_output_tokens" => 16
    }

    {:ok, digest} = Wire.digest(task)
    template = id |> put_in(["fence", "runtime_boot_id"], nil) |> Map.put("evidence_sha256", nil)
    plan = %{identity: template, owner_epoch: 1, inventory_sha256: @inventory}
    preview = Plan.describe(Map.merge(profile.runtime, plan))

    binding = %{
      identity: id,
      owner_epoch: 1,
      inventory_sha256: @inventory,
      plan_sha256: preview.sha256
    }

    wall = now()

    stamp = %{
      observed_at_ms: wall,
      observed_mono_ms: mono(),
      valid_for_ms: 5000,
      profile_sha256: Input.digest(profile)
    }

    records = %{
      owner: %{consent: true, owner_sha256: @owner, automatic_resume: true},
      session: receipt,
      plan: Map.put(plan, :receipt, receipt),
      approval: %{receipt: receipt, plan_sha256: preview.sha256, approvals: preview.approvals},
      capacity: %{
        inventory_sha256: @inventory,
        reason: :idle,
        normal_pressure: true,
        memory_limit_bytes: 2_000_000_000,
        storage_limit_bytes: 2_000_000_000,
        disk_free_bytes: 2_000_000_000
      },
      deployment:
        Map.merge(binding, %{
          resident_bytes: 1000,
          operator_resume: true,
          authorized: true,
          posture: :approved,
          context_tokens: 2048
        }),
      custody: Map.merge(binding, %{receipt: receipt, checkpoint: head, exclusive_engine: true}),
      checkpoint: head,
      drain: %{resource_id: id["resource_id"], checkpoint: head, drained: true},
      activation: %{mode: :manual, report: report(id, wall)}
    }

    records =
      Map.put(records, {:task, digest}, %{
        assignment_sha256: digest,
        attempt_id: task["attempt_id"],
        plan_sha256: preview.sha256,
        authorized: true,
        model: @pin.model,
        workload: "synthetic_chat",
        context_tokens: 2048,
        data_class: :synthetic,
        task_floor: 100,
        max_cost_micros: 0
      })

    records = Map.new(records, fn {key, value} -> {key, Map.put(stamp, :value, value)} end)

    Process.register(
      start_supervised!({Agent, fn -> Map.merge(records, %{profile: profile, mode: :ok}) end}),
      Local
    )

    {:ok, host} = Host.for_release(Local)
    {:ok, opts} = Host.provision(host)

    ctx = %{
      phase: :bound,
      template: template,
      plan_sha256: preview.sha256,
      approvals: preview.approvals,
      owner_epoch: 1,
      inventory_sha256: @inventory,
      identity: id,
      runtime_boot_id: id["fence"]["runtime_boot_id"],
      resident_bytes: 1000
    }

    %{
      profile: profile,
      receipt: receipt,
      head: head,
      task: task,
      digest: digest,
      ctx: ctx,
      id: id,
      host: host,
      cfg: Map.new(opts),
      ca: ca,
      stamp: stamp,
      binding: binding
    }
  end

  defp profile(dir, ca) do
    parent = Path.dirname(dir)

    site = [
      host: {127, 0, 0, 1},
      port: 1,
      server: "fixture",
      server_sha256: @other,
      root: ca.certificate,
      installation_id: @installation,
      device_id: @device,
      public_key_sha256: String.duplicate("a", 64)
    ]

    runtime = %{
      stage: Path.join(parent, "source"),
      directory: Path.join(parent, "owned"),
      helper: Path.join(parent, "ixway-connect-attachment"),
      helper_sha256: @other,
      port: 15_009
    }

    %{channel: site, journal_dir: dir, owner_sha256: @owner, runtime: runtime}
  end

  defp report(id, wall) do
    %{
      "schema_version" => 2,
      "identity" => id,
      "sequence" => 1,
      "reason" => "idle",
      "available" => true,
      "observed_at_ms" => wall,
      "valid_for_ms" => 4000,
      "owner_resume" => true,
      "operator_resume" => true
    }
  end

  defp mono, do: System.monotonic_time(:millisecond)
  defp now, do: System.system_time(:millisecond)

  test "only the release can select a source", c do
    assert Release.source() == nil
    assert Session.new().backend == Identity
    assert Runtime.start(source: Local) == {:error, :disabled}
    assert {:ok, _, s} = Session.handle(Session.new(), "hello", %{})
    assert Session.handle(s, "prepare", %{"source" => "anything"}) == :error
    assert Host.for_release(Identity) == @denied
    assert @denied == Runtime.start_for_test([source: Local] ++ c.profile.channel, c.host)
    assert @denied == Runtime.start_for_test(Keyword.put(c.profile.channel, :port, 2), c.host)
    assert DynamicSupervisor.which_children(IxwayWorker.Supervisor) == []
    refute inspect(c.host) =~ c.profile.journal_dir
  end

  test "profile and consent have strict scopes", c do
    for invalid <- [
          Map.put(c.profile, :callback, Local),
          %{c.profile | channel: Keyword.put(c.profile.channel, :server, "invalid..site")},
          %{c.profile | channel: c.profile.channel ++ [port: 1]},
          %{c.profile | runtime: %{c.profile.runtime | port: 11_434}},
          %{c.profile | runtime: %{c.profile.runtime | directory: c.profile.journal_dir}},
          %{c.profile | runtime: %{c.profile.runtime | stage: "relative"}},
          %{c.profile | owner_sha256: @other}
        ] do
      Local.put(:profile, invalid)
      assert Host.for_release(Local) == @denied
    end

    Local.put(:profile, c.profile)
    Local.change(:owner, %{consent: false})
    assert Host.for_release(Local) == @denied
    refute c.cfg.consent?.()
  end

  test "an exact plan never supplies the independent approvals or measured deployment", c do
    ready = %{phase: :active}
    assert {:ok, options} = Host.review(c.host, c.receipt, :preview, ready)
    assert Plan.describe(Map.new(options)).sha256 == c.ctx.plan_sha256
    previewed = %{c.ctx | phase: :previewed}
    assert {:ok, decision} = Host.review(c.host, c.receipt, :apply, previewed)
    assert Policy.approved?(previewed, :apply, decision)
    assert {:ok, load} = Host.review(c.host, c.receipt, :load, %{c.ctx | phase: :started})
    assert Policy.approved?(previewed, :load, load)
    loaded = %{c.ctx | phase: :loaded}
    assert {:ok, binding} = Host.review(c.host, c.receipt, :bind, loaded)
    assert binding == c.binding
    assert @denied == Host.review(c.host, c.receipt, :bind, %{loaded | runtime_boot_id: "other"})
    assert @denied == Host.review(c.host, c.receipt, :bind, %{loaded | resident_bytes: 999})
    Local.change(:approval, %{approvals: []})
    assert @denied == Host.review(c.host, c.receipt, :apply, previewed)
    assert @denied == Decision.capacity(c.host, previewed)
    assert {:ok, _} = Decision.capacity(c.host, ready)
    Local.put(:plan, nil)
    assert @denied == Host.review(c.host, c.receipt, :preview, ready)
  end

  test "task admission requires the exact assignment, owner and independent witness", c do
    assert :ok == c.cfg.current.(c.id, 1)
    assert :ok == c.cfg.authorize.(c.task)
    assert c.cfg.drained?.()
    assert Host.custody?(c.host, c.receipt, c.id, 1, @inventory, c.head)
    assert Policy.witnessed?(c.host, c.cfg, c.receipt, c.ctx)

    refute Host.custody?(c.host, c.receipt, c.id, 1, @inventory, %{
             c.head
             | sequence: c.head.sequence + 1
           })

    for task <- [
          %{c.task | "attempt_id" => "other"},
          %{c.task | "turn_id" => "other"},
          %{c.task | "owner_epoch" => 2},
          %{c.task | "deadline_ms" => now() - 1},
          %{c.task | "max_output_tokens" => 17}
        ],
        do: assert(@unauthorized == c.cfg.authorize.(task))

    Local.put({:task, c.digest}, nil)
    assert @unauthorized == c.cfg.authorize.(c.task)
    assert :ok == c.cfg.current.(c.id, 1)
    Local.put(:drain, nil)
    refute c.cfg.drained?.()
    Local.put(:custody, nil)
    refute Policy.witnessed?(c.host, c.cfg, c.receipt, c.ctx)
    assert {:error, :revoked} == c.cfg.current.(c.id, 1)
  end

  test "partial, stale, wrong-budget or drifting records withhold new work", c do
    for {key, changes} <- [
          {:session, %{"expires_at_ms" => now() - 1}},
          {:plan, %{inventory_sha256: @other}},
          {:plan, %{owner_epoch: 2}},
          {:approval, %{plan_sha256: @other}},
          {:capacity, %{reason: :pressure}},
          {:capacity, %{normal_pressure: false}},
          {:capacity, %{disk_free_bytes: 1}},
          {:capacity, %{memory_limit_bytes: 1}},
          {:capacity, %{storage_limit_bytes: 1}},
          {:capacity, %{inventory_sha256: @other}},
          {:deployment, %{authorized: false}},
          {:deployment, %{context_tokens: 2048.0}},
          {:deployment, %{posture: :unknown}},
          {:deployment, %{identity: Map.put(c.id, "evidence_sha256", @other)}},
          {:custody, %{exclusive_engine: false}},
          {{:task, c.digest}, %{authorized: false}},
          {{:task, c.digest}, %{max_cost_micros: 1}},
          {{:task, c.digest}, %{task_floor: 99}},
          {{:task, c.digest}, %{data_class: :unknown}},
          {{:task, c.digest}, %{other: true}}
        ] do
      original = Local.get(key)
      Local.change(key, changes)

      assert @unauthorized == c.cfg.authorize.(c.task),
             "rejected change #{inspect(Map.keys(changes))}"

      Local.put(key, original)
    end

    assert :ok == c.cfg.authorize.(c.task)
  end

  test "automatic return needs independent opt-ins and a matching fresh signal", c do
    assert {:ok, %{mode: :manual}} = Host.review(c.host, c.receipt, :resume, c.ctx)
    assert @denied == Host.review(c.host, c.receipt, :sample, c.ctx)
    Local.change(:activation, %{mode: :automatic})
    assert {:ok, %{mode: :automatic}} = Host.review(c.host, c.receipt, :resume, c.ctx)
    Local.change(:owner, %{automatic_resume: false})
    assert @denied == Host.review(c.host, c.receipt, :resume, c.ctx)
    Local.change(:owner, %{automatic_resume: true})
    Local.change(:deployment, %{operator_resume: false})
    assert @denied == Host.review(c.host, c.receipt, :resume, c.ctx)
    Local.change(:deployment, %{operator_resume: true})
    Local.change(:capacity, %{reason: :pressure, normal_pressure: false})
    assert {:error, :pressure} == c.cfg.current.(c.id, 1)
    assert @denied == Host.review(c.host, c.receipt, :resume, c.ctx)
    report = %{Local.get(:activation).value.report | "reason" => "pressure", "available" => false}
    Local.change(:activation, %{mode: :sample, report: report})
    assert {:ok, ^report} = Host.review(c.host, c.receipt, :sample, c.ctx)
    refute Policy.witnessed?(c.host, c.cfg, c.receipt, c.ctx)
    assert Policy.custody?(c.host, c.cfg, c.receipt, c.ctx)
  end

  test "stale clocks, exceptions, oversize records and blocked providers fail closed", c do
    owner = Local.get(:owner)

    for invalid <- [
          %{owner | observed_at_ms: now() - 6000},
          %{owner | observed_mono_ms: mono() - 6000},
          %{owner | observed_at_ms: now() + 6000},
          %{owner | observed_mono_ms: mono() + 6000},
          %{owner | valid_for_ms: 10_000},
          %{owner | value: Map.put(owner.value, :extra, String.duplicate("x", 65_536))},
          %{owner | profile_sha256: @other},
          :unavailable,
          nil
        ] do
      Local.put(:owner, invalid)
      refute c.cfg.consent?.()
    end

    Local.put(:owner, {:blocked, self()})
    started = mono()
    refute c.cfg.consent?.()
    assert mono() - started < 1000
    assert_receive {:waiting, pid}
    ref = Process.monitor(pid)
    assert_receive {:DOWN, ^ref, :process, ^pid, _}, 1000
  end

  test "the serial journal advances its witness on activation, admission and proven refusal", c do
    journal =
      JournalFixture.open(%{directory: c.profile.journal_dir},
        publish: c.cfg.publish,
        authorize: c.cfg.authorize,
        clock: fn -> {now(), mono()} end
      )

    JournalFixture.activate(journal, c.task)
    assert {:ok, active} = Journal.checkpoint(journal)
    assert active.sequence == c.head.sequence + 1
    assert {:ok, ^active} = c.cfg.checkpoint.()
    assert @unauthorized == c.cfg.authorize.(c.task)
    Local.change(:custody, %{checkpoint: active})
    assert {:ok, ticket} = Journal.admit(journal, c.task)
    assert {:ok, pending} = Journal.checkpoint(journal)
    assert pending.sequence == active.sequence + 1
    assert {:ok, ^pending} = c.cfg.checkpoint.()
    assert [_] = Journal.holds(journal)
    assert {:ok, _} = Journal.refuse(ticket, :unavailable)
    assert {:ok, refused} = Journal.checkpoint(journal)
    assert refused.sequence == pending.sequence + 1
    assert {:ok, ^refused} = c.cfg.checkpoint.()
    assert [] = Journal.holds(journal)
  end

  test "a source without an atomic witness cannot be selected", c do
    refute Host.configured?(SplitSource)
    assert @denied == Host.for_release(SplitSource)
    Local.put(:observer, self())
    assert Host.custody?(c.host, c.receipt, c.id, 1, @inventory, c.head)
    assert_received :witness_read
    refute_received :witness_read
    assert :ok == c.cfg.authorize.(c.task)
    assert_received :witness_read
    refute_received :witness_read
  end

  test "a pre-binding checkpoint remains usable without granting custody", c do
    Local.put(:custody, nil)
    assert {:ok, opts} = Host.provision(c.host)
    assert {:ok, c.head} == opts[:checkpoint].()
    refute Host.custody?(c.host, c.receipt, c.id, 1, @inventory, c.head)
    refute Policy.custody?(c.host, c.cfg, c.receipt, c.ctx)
    assert @unauthorized == c.cfg.authorize.(c.task)
  end

  test "both clocks and both observations expire independently", c do
    for key <- [:checkpoint, :custody] do
      original = Local.get(key)

      for expired <- [
            %{original | observed_at_ms: now() - 6000},
            %{original | observed_mono_ms: mono() - 6000},
            %{original | valid_for_ms: 100}
          ] do
        Local.put(key, expired)
        refute Policy.custody?(c.host, c.cfg, c.receipt, c.ctx)
        assert @unauthorized == c.cfg.authorize.(c.task)

        if key == :checkpoint,
          do: assert(@denied == c.cfg.checkpoint.()),
          else: assert({:ok, c.head} == c.cfg.checkpoint.())
      end

      Local.put(key, original)
    end
  end

  test "a malformed or partial read never supplies an authoritative checkpoint", c do
    {:ok, pair} = Local.witness()
    oversized = %{pair.custody | value: %{padding: String.duplicate("x", 65_536)}}

    for response <- [
          {:error, :disputed},
          {:ok, Map.delete(pair, :custody)},
          {:ok, Map.delete(pair, :checkpoint)},
          {:ok, Map.put(pair, :extra, nil)},
          {:ok, %{pair | custody: %{}}},
          {:ok, %{pair | custody: oversized}},
          {:ok, %{pair | checkpoint: %{pair.checkpoint | profile_sha256: @other}}},
          {:ok, %{pair | custody: %{pair.custody | profile_sha256: @other}}}
        ] do
      Local.put(:snapshot, response)
      assert @denied == c.cfg.checkpoint.()
      assert @denied == Host.provision(c.host)
      assert @unauthorized == c.cfg.authorize.(c.task)
    end
  end

  test "an independent checkpoint cannot confer a different engine's authority", c do
    original = Local.get(:custody)

    for change <- [
          %{checkpoint: %{c.head | sha256: @other}},
          %{checkpoint: %{c.head | sequence: c.head.sequence + 1}},
          %{inventory_sha256: @other},
          %{plan_sha256: @other},
          %{identity: Map.put(c.id, "resource_id", "other")},
          %{receipt: Map.put(c.receipt, "channel_sha256", @owner)},
          %{owner_epoch: 2},
          %{exclusive_engine: false},
          %{unexpected: true}
        ] do
      Local.change(:custody, change)
      assert {:ok, c.head} == c.cfg.checkpoint.()
      refute Host.custody?(c.host, c.receipt, c.id, 1, @inventory, c.head)
      assert @unauthorized == c.cfg.authorize.(c.task)
      Local.put(:custody, original)
    end

    assert :ok == c.cfg.authorize.(c.task)
    Local.change(:owner, %{consent: false})
    refute Policy.custody?(c.host, c.cfg, c.receipt, c.ctx)
    assert @unauthorized == c.cfg.authorize.(c.task)
  end

  test "a partially published checkpoint cannot advance the writer or authorize a task", c do
    next = %{sequence: c.head.sequence + 1, sha256: @other}
    Local.put(:mode, :partial)
    assert {:error, :unconfirmed} == c.cfg.publish.(next)
    assert @denied == c.cfg.checkpoint.()
    assert @unauthorized == c.cfg.authorize.(c.task)
    Agent.update(Local, &Map.delete(&1, :snapshot))
    assert {:ok, next} == c.cfg.checkpoint.()
    assert @unauthorized == c.cfg.authorize.(c.task)
    later = %{sequence: next.sequence + 1, sha256: @owner}
    assert {:error, :unconfirmed} == c.cfg.publish.(later)
  end

  test "a committed transition during live review uses one fresh custody snapshot", c do
    Local.put(:mode, :together)

    journal =
      JournalFixture.open(%{directory: c.profile.journal_dir},
        publish: c.cfg.publish,
        authorize: c.cfg.authorize,
        clock: fn -> {now(), mono()} end
      )

    observer = self()

    cfg = %{
      c.cfg
      | check: fn ->
          result = c.cfg.check.()
          send(observer, {:checked, self()})

          receive do
            :continue -> result
          after
            2000 -> :error
          end
        end,
        checkpoint: fn ->
          send(observer, :split_read)
          c.cfg.checkpoint.()
        end
    }

    assert Policy.custody?(c.host, c.cfg, c.receipt, c.ctx)
    reader = Task.async(fn -> Policy.custody?(c.host, cfg, c.receipt, c.ctx) end)
    assert_receive {:checked, pid}, 1000
    JournalFixture.activate(journal, c.task)
    send(pid, :continue)
    assert Task.await(reader)
    refute_received :split_read
    assert {:ok, active} = Journal.checkpoint(journal)
    assert active.sequence == c.head.sequence + 1
    assert {:ok, ^active} = c.cfg.checkpoint.()
    refute Host.custody?(c.host, c.receipt, c.id, 1, @inventory, c.head)
    assert Host.custody?(c.host, c.receipt, c.id, 1, @inventory, active)
    assert :ok == c.cfg.authorize.(c.task)
  end

  test "a fork of the witnessed head cannot be used as the next predecessor", c do
    changed = %{c.head | sha256: @other}
    Local.change(:checkpoint, changed)
    next = %{sequence: c.head.sequence + 1, sha256: @owner}
    assert {:error, :unconfirmed} == c.cfg.publish.(next)
    assert {:ok, ^changed} = c.cfg.checkpoint.()
  end

  test "the journal needs the exact durable successor and independent readback", c do
    next = %{sequence: c.head.sequence + 1, sha256: @other}
    assert {:ok, c.head} == c.cfg.checkpoint.()
    assert {:error, :unconfirmed} == c.cfg.publish.(%{next | sequence: next.sequence + 1})

    for mode <- [:lost, :uncommitted] do
      Local.put(:mode, mode)
      assert {:error, :unconfirmed} == c.cfg.publish.(next)
      assert {:ok, c.head} == c.cfg.checkpoint.()
    end

    Local.put(:mode, :ok)
    assert :ok == c.cfg.publish.(next)
    assert {:ok, next} == c.cfg.checkpoint.()
    assert {:error, :unconfirmed} == c.cfg.publish.(next)
    refute c.cfg.drained?.()
    refute Host.custody?(c.host, c.receipt, c.id, 1, @inventory, next)
  end

  test "successful HTTP cannot prove termination or replace a matching audited record", c do
    response = %{status: 200, stream: false}
    query = JournalFixture.query(c.task)
    assert :unknown == c.cfg.confirm.(c.task, response)
    assert {:error, :verification_required} == c.cfg.verify.(query, "incident")
    key = {:physical, c.digest}

    proof = %{
      assignment: c.task,
      verdict: :completed,
      checkpoint: c.head,
      reference_sha256: Recipe.sha("incident"),
      independently_verified: true
    }

    Local.put(key, Map.put(c.stamp, :value, proof))
    assert :completed == c.cfg.confirm.(c.task, response)
    assert :unknown == c.cfg.confirm.(c.task, %{response | status: 500})
    assert {:ok, :completed} == c.cfg.verify.(query, "incident")
    assert {:error, :verification_required} == c.cfg.verify.(query, "other")

    for verdict <- [:cancelled, :not_started] do
      Local.change(key, %{verdict: verdict})
      assert :unknown == c.cfg.confirm.(c.task, response)
      assert {:ok, verdict} == c.cfg.verify.(query, "incident")
    end

    for changes <- [
          %{independently_verified: false},
          %{checkpoint: %{c.head | sha256: @other}},
          %{assignment: %{c.task | "attempt_id" => "other"}},
          %{verdict: :unknown}
        ] do
      Local.put(key, Map.put(c.stamp, :value, Map.merge(proof, changes)))
      assert :unknown == c.cfg.confirm.(c.task, response)
      assert {:error, :verification_required} == c.cfg.verify.(query, "incident")
    end
  end

  test "the real controller can commission with independently committed authority and cannot invent it",
       c do
    {:ok, h} = Runtime.start_for_test(c.profile.channel, c.host)
    {:ok, point} = Runtime.public_key(h)
    challenge = Base.url_encode64(<<1::256>>, padding: false)
    assert {:ok, _} = Runtime.certification(h, challenge, @other)
    der = Authority.certify(c.ca, "worker", point, :client, days: 1)
    assert {:ok, leaf} = Runtime.install(h, der)
    receipt = %{c.receipt | "channel_sha256" => leaf}
    Local.change(:session, %{"channel_sha256" => leaf})
    assert :ok = Runtime.accept(h, receipt)
    assert Runtime.current?(h, receipt)
    Local.change(:owner, %{consent: false})
    refute Runtime.current?(h, receipt)
    Local.change(:owner, %{consent: true})
    refute Runtime.current?(h, receipt)
    :ok = Runtime.stop(h)
  end

  # Exercise the real control, channel, transport and Tether pair without
  # starting an engine. The synthetic loaded attachment cannot run a turn.
  defmodule Loaded do
    use GenServer, restart: :temporary
    def start_link(state), do: GenServer.start_link(__MODULE__, state)
    @impl true
    def init(state), do: {:ok, state}
    @impl true
    def handle_call(:status, _, %{phase: :bound} = state) do
      case Local.get(:probe) do
        {:hold, observer} ->
          send(observer, {:checking_residency, self()})

          receive do
            :resident -> {:reply, {:ok, state}, state}
            :absent -> {:reply, {:error, :unverified_residency}, state}
          after
            1500 -> {:reply, {:error, :timeout}, state}
          end

        :absent ->
          {:reply, {:error, :unverified_residency}, state}

        _ ->
          {:reply, {:ok, state}, state}
      end
    end

    def handle_call(op, _, state) when op in [:doctor, :status],
      do: {:reply, {:ok, state}, state}

    def handle_call({:bind, id}, _, %{identity: id} = state),
      do: {:reply, :ok, %{state | phase: :bound}}

    # Permit a single synthetic reservation. There is no engine socket.
    def handle_call(
          {:authorize, %{"identity" => id} = assignment},
          _,
          %{phase: :bound, identity: id} = state
        ) do
      if assignment === Local.get(:authorized_request),
        do: {:reply, :ok, state},
        else: {:reply, {:error, :disabled}, state}
    end

    def handle_call(:disconnect, _, state), do: {:reply, :ok, state}
    def handle_call(_, _, state), do: {:reply, {:error, :disabled}, state}
  end

  defmodule Endpoint do
    @behaviour Tether.Handler
    @impl true
    def handle_call("bind", %{assigns: {observer, role, token}}) do
      send(observer, {:register, role, self()})

      receive do
        :confirm -> {"ready", token}
        :refuse -> "refused"
      after
        2200 -> "refused"
      end
    end

    def handle_call({"availability", {tag, _} = pair, report}, %{
          assigns: {observer, "control", tag}
        }) do
      case Local.get(:reports) do
        :observe ->
          send(observer, {:publication, report})
          "recorded"

        :record ->
          send(observer, {:wire_report, pair, report})
          "recorded"

        :block ->
          send(observer, {:blocked_report, self(), pair, report})

          receive do
            {:reply, reply} -> reply
          after
            1800 -> "refused"
          end

        _ ->
          send(observer, :unexpected_publication)
          "refused"
      end
    end

    def handle_call(_, %{assigns: {observer, _, _}}) do
      send(observer, :unexpected_publication)
      "refused"
    end
  end

  defp dial(c, lifetime \\ 60_000) do
    observer = self()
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
           hello: %{"installation_id" => @installation, "offer" => Wire.offer()},
           authenticate: fn %{"role" => role, "receipt" => receipt}, %{certificate: der} ->
             if receipt["channel_sha256"] === Authority.fingerprint(der),
               do: {:ok, role, {observer, role, :crypto.strong_rand_bytes(16)}},
               else: {:error, :refused}
           end,
           handler: Endpoint
         ]}
      )

    Local.put(:listener, listener)

    site =
      Keyword.merge(c.profile.channel,
        port: Tether.address(listener),
        server: "gateway",
        server_sha256: Authority.fingerprint(gateway.certificate)
      )

    profile = %{c.profile | channel: site}
    digest = Input.digest(profile)

    Agent.update(Local, fn records ->
      Map.new(records, fn
        {:profile, _} -> {:profile, profile}
        {key, %{profile_sha256: _} = value} -> {key, %{value | profile_sha256: digest}}
        pair -> pair
      end)
    end)

    loaded = %{
      phase: :loaded,
      runtime_boot_id: c.ctx.runtime_boot_id,
      identity: c.id,
      resident_bytes: c.ctx.resident_bytes,
      sha256: c.ctx.plan_sha256,
      engine_port: profile.runtime.port
    }

    attachment = start_supervised!({Loaded, loaded})

    task =
      Task.async(fn ->
        {:ok, host} = Host.for_release(Local)
        {:ok, h} = Runtime.start_for_test(site, host)

        try do
          {:ok, point} = Runtime.public_key(h)

          {:ok, _} =
            Runtime.certification(h, Base.url_encode64(<<1::256>>, padding: false), @other)

          {:ok, leaf} =
            Runtime.install(h, Authority.certify(c.ca, "worker", point, :client, days: 1))

          receipt = %{c.receipt | "channel_sha256" => leaf, "expires_at_ms" => now() + lifetime}
          Local.change(:session, receipt)
          for key <- [:plan, :approval, :custody], do: Local.change(key, %{receipt: receipt})
          :ok = Runtime.accept(h, receipt)
          # Supply only the synthetic loaded state. Real bind, membership,
          # local review, recovery gate and journal checks remain in place.
          {:ok, opts} = Host.review(host, receipt, :preview, %{phase: :active})
          plan = Plan.describe(Map.new(opts))

          :sys.replace_state(h.worker.pid, fn state ->
            %{state | runtime: attachment, plan: plan}
          end)

          :ets.insert(h.table, {:context, %{c.ctx | phase: :loaded}})
          send(observer, {:controller, h.worker})
          result = Runtime.operation(h, "bind", %{})
          send(observer, {:bound, result})

          commands(h, observer)
        after
          Runtime.stop(h)
        end
      end)

    assert_receive {:controller, worker}, 2000
    assert_receive {:register, first, peer}, 2000
    send(peer, :confirm)
    assert_receive {:register, second, pending}, 2000
    assert Enum.sort([first, second]) == ~w(control data)
    refute_receive {:bound, _}, 60
    {task, worker, pending}
  end

  defp commands(h, observer) do
    receive do
      :finish ->
        :ok

      {:command, op} ->
        send(observer, {:local_reply, op, Runtime.operation(h, op, %{})})
        commands(h, observer)
    after
      4000 -> :ok
    end
  end

  defp command(task, op) do
    send(task.pid, {:command, op})
    assert_receive {:local_reply, ^op, {:ok, %{}}}, 1000
  end

  defp bound(c) do
    {task, worker, pending} = dial(c)
    send(pending, :confirm)
    assert_receive {:bound, {:ok, %{}}}, 2000
    Local.put(:reports, :record)
    Local.put(:mode, :together)
    {task, worker}
  end

  defp activate(task, c, mode, seq) do
    wall = now()
    sample = %{report(c.id, wall) | "sequence" => seq}
    Local.put(:capacity, %{Local.get(:capacity) | observed_at_ms: wall, observed_mono_ms: mono()})
    Local.change(:activation, %{mode: mode, report: sample})
    command(task, if(mode == :manual, do: "resume", else: "sample"))
    assert_receive {:wire_report, pair, ^sample}
    pair
  end

  defp closed(worker, reason) do
    assert {:ok, %{available?: false, fresh?: false, reason: ^reason}} = Controller.status(worker)
    refute_received :unexpected_publication
  end

  defp check_denial(report, id, reason, sequence, since) do
    assert :ok = Wire.validate(:availability, report)

    assert %{
             "identity" => ^id,
             "available" => false,
             "reason" => ^reason,
             "owner_resume" => false,
             "operator_resume" => false,
             "sequence" => ^sequence,
             "observed_at_ms" => observed,
             "valid_for_ms" => lifetime
           } = report

    assert observed >= since and observed <= now()
    assert lifetime in 1..5000
  end

  @tag :withdrawal
  test "binding stays silent through pause and drain until the first positive offer", c do
    {task, worker} = bound(c)
    command(task, "pause")
    command(task, "drain")
    closed(worker, :draining)
    assert {:ok, %{next_step: :manual_resume}} = Controller.status(worker)
    refute_received {:wire_report, _, _}
    pair = activate(task, c, :manual, 1)
    assert {:ok, %{available?: true}} = Controller.status(worker)
    since = now()
    command(task, "pause")
    assert_receive {:wire_report, ^pair, denial}, 1000
    check_denial(denial, c.id, "paused", 2, since)
    closed(worker, :paused)
    assert {:ok, %{next_step: :reenroll}} = Controller.status(worker)
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  test "repeated pause closes synchronously even while the controller cannot publish", c do
    {task, worker} = bound(c)
    pair = activate(task, c, :manual, 1)
    gate = :sys.get_state(worker.pid).gate
    :sys.suspend(worker.pid)
    since = now()

    try do
      command(task, "pause")
      command(task, "pause")
      assert %{fresh?: false, reason: :paused} = IxwayWorker.Recovery.status(gate)
      refute_received {:wire_report, _, _}
    after
      :sys.resume(worker.pid)
    end

    assert_receive {:wire_report, ^pair, denial}, 1000
    check_denial(denial, c.id, "paused", 2, since)
    closed(worker, :paused)
    command(task, "pause")

    assert {:error, :withdrawn} =
             Controller.report(worker, %{report(c.id, now()) | "sequence" => 3}, :manual)

    refute_receive {:wire_report, _, _}, 100
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  test "drain preserves active custody through a delayed and refused negative acknowledgement",
       c do
    {task, worker} = bound(c)
    pair = activate(task, c, :manual, 1)
    assert ^pair = activate(task, c, :sample, 17)
    journal = :sys.get_state(worker.pid).journal
    Local.put(:authorized_request, c.task)
    {owner, _} = JournalFixture.execute(journal, c.task)
    assert_receive {:running, ^owner, _}
    Local.put(:reports, :block)
    since = now()
    command(task, "drain")
    assert_receive {:blocked_report, peer, ^pair, denial}, 1000
    check_denial(denial, c.id, "draining", 18, since)
    assert Journal.holds(journal) == [JournalFixture.query(c.task)]
    refute_received {:cancel, ^owner, _}
    send(peer, {:reply, "refused"})
    command(task, "drain")

    assert {:ok, %{available?: false, fresh?: false, held?: true, next_step: :reconcile_attempt}} =
             Controller.status(worker)

    refute_receive {:blocked_report, _, _, _}, 100
    refute_received {:cancel, ^owner, _}
    assert Journal.holds(journal) == [JournalFixture.query(c.task)]
    JournalFixture.finish(owner, :completed)
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  test "a positive acknowledgement arriving after drain can only publish a denial", c do
    {task, worker} = bound(c)
    Local.put(:reports, :block)
    pending = Task.async(fn -> Controller.report(worker, report(c.id, now()), :manual) end)
    assert_receive {:blocked_report, peer, pair, %{"available" => true}}, 1000
    since = now()
    command(task, "drain")
    Local.put(:reports, :record)
    send(peer, {:reply, "recorded"})
    assert {:error, :withdrawn} = Task.await(pending)
    assert_receive {:wire_report, ^pair, denial}, 1000
    check_denial(denial, c.id, "draining", 2, since)
    closed(worker, :draining)
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  test "a refused first offer never becomes a withdrawal report", c do
    {task, worker} = bound(c)
    Local.put(:reports, :block)
    pending = Task.async(fn -> Controller.report(worker, report(c.id, now()), :manual) end)
    assert_receive {:blocked_report, peer, _, %{"available" => true}}, 1000
    command(task, "pause")
    Local.put(:reports, :record)
    send(peer, {:reply, "refused"})
    assert {:error, :withdrawn} = Task.await(pending)
    closed(worker, :paused)
    refute_received {:wire_report, _, _}
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  test "the installed withdrawal is owner-only and the low-level withdrawal stays local", c do
    {task, worker} = bound(c)
    activate(task, c, :manual, 1)
    assert {:error, :not_authorized} = Controller.withdraw_offer(worker, :paused)
    assert {:ok, %{available?: true}} = Controller.status(worker)
    assert :ok = Controller.withdraw(worker, :paused)
    closed(worker, :paused)
    assert {:ok, %{next_step: :manual_resume}} = Controller.status(worker)
    refute_received {:wire_report, _, _}
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  test "a queued withdrawal cannot use a replacement data link", c do
    {task, worker} = bound(c)
    pair = activate(task, c, :manual, 1)
    channel = :sys.get_state(worker.pid).channel
    :sys.suspend(worker.pid)

    try do
      command(task, "pause")
      Tether.kick(Tether.whereis(Local.get(:listener), "data"))
      assert_receive {:register, "data", peer}, 2500
      send(peer, :confirm)

      JournalFixture.wait(fn ->
        match?({:ok, %{pair: new_pair}} when new_pair != pair, IxwayWorker.Channel.link(channel))
      end)
    after
      :sys.resume(worker.pid)
    end

    closed(worker, :paused)

    assert {:error, :withdrawn} =
             Controller.report(worker, %{report(c.id, now()) | "sequence" => 3}, :manual)

    refute_received {:wire_report, _, _}
    send(task.pid, :finish)
    Task.await(task)
  end

  for loss <- [:revocation, :expiry] do
    @tag :withdrawal
    test "queued denial stops at independent #{loss}", c do
      {task, worker} = bound(c)
      activate(task, c, :manual, 1)
      :sys.suspend(worker.pid)

      try do
        command(task, "drain")

        case unquote(loss) do
          :revocation -> Local.change(:owner, %{consent: false})
          :expiry -> Local.put(:session, %{Local.get(:session) | observed_mono_ms: mono() - 5000})
        end
      after
        :sys.resume(worker.pid)
      end

      assert {:ok, %{available?: false}} = Controller.status(worker)
      assert {:ok, []} = Controller.holds(worker)
      refute_received {:wire_report, _, _}
      send(task.pid, :finish)
      Task.await(task)
    end
  end

  @tag :withdrawal
  test "exhausting the safe sequence range closes locally without wrapping", c do
    {task, worker} = bound(c)
    activate(task, c, :manual, 9_007_199_254_740_991)
    command(task, "pause")
    closed(worker, :paused)
    refute_received {:wire_report, _, _}
    send(task.pid, :finish)
    Task.await(task)
  end

  @tag :withdrawal
  @tag :drain_status
  test "status between closing the installed latch and the local drain cannot cancel work", c do
    {task, worker} = bound(c)
    activate(task, c, :manual, 1)
    %{journal: journal, gate: gate} = :sys.get_state(worker.pid)
    Local.put(:authorized_request, c.task)
    {owner, _} = JournalFixture.execute(journal, c.task)
    assert_receive {:running, ^owner, _}

    # Stop at the exact compare/exchange in Publication.withdraw_offer/2
    # before Admission.withdraw/2 advances the revision and closes Recovery.
    assert :ok = :atomics.compare_exchange(worker.latch, 3, 1, 2)
    assert {:ok, %{fresh?: false, available?: false, held?: true}} = Controller.status(worker)
    assert %{reason: :idle, sequence: 1} = IxwayWorker.Recovery.status(gate)
    assert :ok = Controller.withdraw(worker, :draining)
    assert %{reason: :draining, fresh?: false} = IxwayWorker.Recovery.status(gate)
    assert Journal.holds(journal) == [JournalFixture.query(c.task)]
    refute_receive {:cancel, ^owner, _}, 100
    JournalFixture.finish(owner, :completed)
    send(task.pid, :finish)
    Task.await(task)
  end

  test "bind waits for both authenticated roles and grants no availability", c do
    {task, worker, pending} = dial(c)
    # The first local pair lookup may time out while the handler is blocked.
    refute_receive {:bound, _}, 1050
    send(pending, :confirm)
    assert_receive {:bound, {:ok, %{}}}, 2000

    assert {:ok,
            %{
              connected?: true,
              available?: false,
              fresh?: false,
              held?: false,
              status_only?: false,
              reason: :paused
            }} = IxwayWorker.Controller.status(worker)

    assert {:ok, []} == IxwayWorker.Controller.holds(worker)
    refute_received :unexpected_publication
    send(task.pid, :finish)
    Task.await(task)
  end

  defp refused(task, worker) do
    assert_receive {:bound, @denied}, 3500
    assert IxwayWorker.Controller.Admission.retired?(worker)
    assert {:ok, []} == IxwayWorker.Controller.holds(worker)
    refute_received :unexpected_publication
    send(task.pid, :finish)
    Task.await(task)
  end

  test "a refused role never substitutes a connection for a registered pair", c do
    {task, worker, pending} = dial(c, 1500)
    send(pending, :refuse)
    refused(task, worker)
  end

  test "the receipt deadline bounds a blocked registration", c do
    {task, worker, pending} = dial(c, 900)
    refused(task, worker)
    send(pending, :confirm)
    refute_received {:bound, {:ok, _}}
  end

  test "pause fences a bind even when both roles subsequently register", c do
    {task, worker, pending} = dial(c)
    assert :ok = IxwayWorker.Controller.withdraw(worker, :paused)
    send(pending, :confirm)
    refused(task, worker)
  end

  test "withdrawn owner consent prevents a late successful bind", c do
    {task, worker, pending} = dial(c)
    Local.change(:owner, %{consent: false})
    send(pending, :confirm)
    refused(task, worker)
  end

  test "registration cannot overrule a changed capacity decision", c do
    {task, worker, pending} = dial(c)
    Local.change(:capacity, %{reason: :pressure, normal_pressure: false})
    send(pending, :confirm)
    refused(task, worker)
  end

  test "losing the control owner during registration leaves the worker closed", c do
    {task, worker, pending} = dial(c)
    monitor = Process.monitor(worker.pid)
    Task.shutdown(task, :brutal_kill)
    send(pending, :confirm)
    assert_receive {:DOWN, ^monitor, :process, _, _}, 3500
    refute_received {:bound, {:ok, _}}
    refute_received :unexpected_publication
    assert {:ok, c.head} == Journal.inspect_head(c.profile.journal_dir)
  end

  defp offered(c) do
    {task, worker, pending} = dial(c)
    send(pending, :confirm)
    assert_receive {:bound, {:ok, %{}}}, 2000
    Local.put(:reports, :observe)
    Local.put(:mode, :together)
    assert :ok = Controller.report(worker, report(c.id, now()), :manual)
    assert_receive {:publication, %{"available" => true}}
    assert {:ok, %{available?: true}} = Controller.status(worker)
    {task, worker}
  end

  test "residency loss closes the gate without blocking negative reports", c do
    {task, worker} = offered(c)

    Local.put(:probe, :absent)
    sample = %{report(c.id, now()) | "sequence" => 2}
    assert {:error, :unavailable} = Controller.report(worker, sample, :sample)
    refute_received {:publication, _}
    assert {:ok, %{available?: false, fresh?: false}} = Controller.status(worker)
    denied = %{report(c.id, now()) | "reason" => "paused", "available" => false, "sequence" => 3}
    assert :ok = Controller.report(worker, denied, :sample)
    assert_receive {:publication, %{"available" => false}}
    assert {:ok, []} = Controller.holds(worker)
    send(task.pid, :finish)
    Task.await(task)
  end

  test "an absent model never resolves an outstanding physical hold", c do
    {task, worker} = offered(c)
    journal = :sys.get_state(worker.pid).journal
    Local.put(:authorized_request, c.task)
    {owner, _} = JournalFixture.execute(journal, c.task)
    assert_receive {:running, ^owner, _}
    assert {:ok, %{fresh?: true, available?: false, held?: true}} = Controller.status(worker)
    assert :ok = Controller.report(worker, %{report(c.id, now()) | "sequence" => 2}, :sample)
    assert_receive {:publication, %{"available" => true}}
    Local.put(:probe, :absent)
    assert {:ok, %{fresh?: false, available?: false, held?: true}} = Controller.status(worker)
    assert_receive {:cancel, ^owner, _}
    assert Journal.holds(journal) == [JournalFixture.query(c.task)]
    assert %{"execution" => "unknown"} = JournalFixture.status(journal, c.task)
    JournalFixture.finish(owner, :cancelled)
    assert [] == Journal.holds(journal)
    send(task.pid, :finish)
    Task.await(task)
  end

  for mode <- [:withdrawal, :report] do
    test "a late sample cannot change a drained #{mode} when residency is unavailable", c do
      late_sample(c, unquote(mode))
    end
  end

  defp late_sample(c, mode) do
    {task, worker} = offered(c)

    if mode == :withdrawal do
      assert :ok = Controller.withdraw(worker, :draining)
    else
      denied = %{
        report(c.id, now())
        | "reason" => "draining",
          "available" => false,
          "sequence" => 2
      }

      assert :ok = Controller.report(worker, denied, :sample)
      assert_receive {:publication, %{"available" => false}}
    end

    Local.put(:probe, :absent)
    sample = %{report(c.id, now()) | "sequence" => 3}
    assert {:error, :resume_required} = Controller.report(worker, sample, :sample)

    assert {:ok, %{fresh?: false, available?: false, reason: :draining}} =
             Controller.status(worker)

    refute_received {:publication, _}
    send(task.pid, :finish)
    Task.await(task)
  end

  test "an approved device assignment cannot send other text to the local endpoint", c do
    {task, worker} = offered(c)
    state = :sys.get_state(worker.pid)
    {:ok, listener} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(listener)
    {:ok, callbacks} = Controller.Admission.callbacks(state, c.id, 1, port)
    Local.put(:authorized_request, c.task)
    {:ok, handle} = callbacks[:admit].(c.task)
    payload = IxwayWorker.BridgeFixture.request()
    exchange = IxwayWorker.BridgeExchange.new(self(), [payload], fn _ -> :ok end)
    assert :ok = IxwayWorker.Bridge.serve(handle, exchange, IxwayWorker.BridgeExchange)
    assert_received :eof
    assert_received {:status, 422, _}
    assert_received {:finish, %{"execution" => "refused_before_start"}}
    assert {:error, :timeout} = :gen_tcp.accept(listener, 0)
    assert Journal.holds(state.journal) == []
    assert {:error, :duplicate} = callbacks[:admit].(c.task)
    :gen_tcp.close(listener)
    send(task.pid, :finish)
    Task.await(task)
  end

  defp admission(worker, id) do
    state = :sys.get_state(worker.pid)
    {_, port} = state.plan.endpoint
    {:ok, callbacks} = Controller.Admission.callbacks(state, id, 1, port)
    {callbacks[:admit], state.journal}
  end

  for result <- [:absent, :paused, :expired, :cancelled, :ready] do
    test "recheck a waiting admission after the local probe, result #{result}", c do
      delayed_admission(c, unquote(result))
    end
  end

  defp delayed_admission(c, result) do
    {task, worker} = offered(c)
    {admit, journal} = admission(worker, c.id)

    assignment =
      if result == :expired do
        short = %{c.task | "deadline_ms" => now() + 300}
        {:ok, digest} = Wire.digest(short)
        decision = Local.get({:task, c.digest})
        Local.put({:task, digest}, put_in(decision.value.assignment_sha256, digest))
        short
      else
        c.task
      end

    Local.put(:authorized_request, assignment)
    Local.put(:probe, {:hold, self()})

    waiting =
      Task.async(fn ->
        case admit.(assignment) do
          {:ok, handle} ->
            # The only positive control stops before any physical handoff.
            assert {:ok, %{"execution" => "refused_before_start"}} =
                     Journal.refuse(handle.ticket, :unavailable)

            :accepted

          {:error, _} = error ->
            error
        end
      end)

    assert_receive {:checking_residency, observer}, 1000
    assert Journal.holds(journal) == [JournalFixture.query(assignment)]
    assert {:error, :duplicate} = admit.(assignment)
    assert {:error, :capacity} = admit.(JournalFixture.next(assignment))
    refute_received {:checking_residency, _}
    if result == :paused, do: assert(:ok = Controller.withdraw(worker, :paused))
    if result == :expired, do: JournalFixture.wait(fn -> Journal.holds(journal) == [] end)

    if result == :cancelled do
      assert {:ok, %{"reason" => "cancel_requested"}} =
               Journal.reconcile(journal, :cancel, JournalFixture.query(assignment))
    end

    assert Task.yield(waiting, 0) == nil
    send(observer, if(result == :absent, do: :absent, else: :resident))
    outcome = Task.await(waiting)

    if result == :ready,
      do: assert(outcome == :accepted),
      else: assert(match?({:error, _}, outcome))

    if result == :absent do
      Local.put(:probe, :ready)
      assert {:ok, %{fresh?: false, available?: false}} = Controller.status(worker)
    end

    assert [] == Journal.holds(journal)
    assert %{"execution" => "refused_before_start"} = JournalFixture.status(journal, assignment)
    refute_received {:publication, _}
    refute_received {:checking_residency, _}
    send(task.pid, :finish)
    Task.await(task)
  end

  for {withdrawal, result} <- [paused: :absent, draining: :resident] do
    test "preserve #{withdrawal} when the delayed probe reports #{result}", c do
      {task, worker, pending} = dial(c)
      send(pending, :confirm)
      assert_receive {:bound, {:ok, %{}}}, 2000
      Local.put(:probe, {:hold, self()})
      Local.put(:mode, :together)
      waiting = Task.async(fn -> Controller.report(worker, report(c.id, now()), :manual) end)
      assert_receive {:checking_residency, observer}, 1500
      reason = unquote(withdrawal)
      assert :ok = Controller.withdraw(worker, reason)
      assert Task.yield(waiting, 0) == nil
      send(observer, unquote(result))
      assert {:error, :withdrawn} = Task.await(waiting)

      assert {:ok, %{fresh?: false, available?: false, reason: ^reason}} =
               Controller.status(worker)

      refute_received :unexpected_publication
      send(task.pid, :finish)
      Task.await(task)
    end
  end
end
