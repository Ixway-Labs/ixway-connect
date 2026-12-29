Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.RecoveryTest do
  use ExUnit.Case, async: true
  alias IxwayWorker.{Journal, JournalFixture, Recovery}

  setup do
    fixture = JournalFixture.fixture()
    a = Map.put(fixture.assignment, "deadline_ms", System.system_time(:millisecond) + 30_000)
    id = a["identity"]
    initial = self()
    signals = :ets.new(:signals, [:set, :protected])
    :ets.insert(signals, {:current, :ok})

    gate =
      start_supervised!(
        {Recovery,
         identity: id,
         owner_epoch: 1,
         current: fn ^id, 1 -> :ets.lookup_element(signals, :current, 2) end,
         close: fn reason -> send(initial, {:closed, reason}) end}
      )

    guard = Recovery.guard(gate)

    journal =
      start_supervised!(
        {Journal,
         directory: fixture.directory, drain_ms: 50, authorize: &Recovery.authorize(guard, &1)}
      )

    %{assignment: a, gate: gate, guard: guard, journal: journal, signals: signals}
  end

  defp report(c, n, attrs \\ %{}) do
    Map.merge(
      %{
        "schema_version" => 2,
        "identity" => c.assignment["identity"],
        "available" => true,
        "reason" => "idle",
        "owner_resume" => true,
        "operator_resume" => true,
        "sequence" => n,
        "observed_at_ms" => System.system_time(:millisecond),
        "valid_for_ms" => 5000
      },
      attrs
    )
  end

  defp resume(c, n, mode \\ :manual, attrs \\ %{}) do
    {:ok, head} = Journal.checkpoint(c.journal)
    Recovery.resume(c.gate, c.journal, head, report(c, n, attrs), mode)
  end

  test "a report or reconnect cannot create local consent", c do
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
    assert {:error, :resume_required} = Recovery.sample(c.gate, report(c, 1))
    assert {:error, :explicit_resume_required} = resume(c, 1, :automatic)
    assert :ok = resume(c, 1)
    assert :ok = Recovery.authorize(c.guard, c.assignment)
    assert :ok = Recovery.withdraw(c.gate, :paused)
    assert {:error, :explicit_resume_required} = resume(c, 2, :automatic)
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
    assert :ok = resume(c, 2)
    assert {:error, :stale_report} = Recovery.sample(c.gate, report(c, 2))
    assert :ok = Recovery.sample(c.gate, report(c, 3))
    assert %{fresh?: true, available?: true, held?: false, sequence: 3} = Recovery.status(c.gate)
  end

  for reason <- [
        :active,
        :asleep,
        :on_battery,
        :outside_schedule,
        :pressure,
        :thermal,
        :contention
      ] do
    @reason reason
    test "#{reason} loss requires an unchanged binding and two renewed choices", c do
      assert :ok = resume(c, 1)
      reason = @reason

      assert {:error, ^reason} =
               Recovery.sample(
                 c.gate,
                 report(c, 2, %{"available" => false, "reason" => Atom.to_string(reason)})
               )

      assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
      assert {:error, :stale_report} = resume(c, 2, :automatic)

      for flag <- ~w(owner_resume operator_resume) do
        assert {:error, :explicit_resume_required} = resume(c, 3, :automatic, %{flag => false})
      end

      assert :ok = resume(c, 3, :automatic)
      assert :ok = Recovery.authorize(c.guard, c.assignment)
    end
  end

  for flag <- ~w(owner_resume operator_resume) do
    @flag flag
    test "missing prior #{@flag} opt-in precludes automatic return", c do
      assert :ok = resume(c, 1, :manual, %{@flag => false})
      assert :ok = Recovery.withdraw(c.gate, :asleep)
      assert {:error, :explicit_resume_required} = resume(c, 2, :automatic)
      assert :ok = resume(c, 2)
    end
  end

  for attrs <- [
        %{"reason" => "paused"},
        %{"owner_resume" => false},
        %{"operator_resume" => false}
      ] do
    @attrs attrs
    test "a new negative report during suspension requires manual return for #{inspect(attrs)}",
         c do
      assert :ok = resume(c, 1)
      assert :ok = Recovery.withdraw(c.gate, :asleep)
      assert %{next_step: :fresh_report} = Recovery.status(c.gate)
      denied = Map.merge(%{"available" => false, "reason" => "active"}, @attrs)
      assert {:error, _} = Recovery.sample(c.gate, report(c, 2, denied))

      assert %{next_step: :manual_resume, automatic?: false, sequence: 2} =
               Recovery.status(c.gate)

      assert {:error, :explicit_resume_required} = resume(c, 3, :automatic)
      assert :ok = resume(c, 3)
      assert %{next_step: :ready} = Recovery.status(c.gate)
    end
  end

  test "revocation closes all links, survives renewed signals and cannot be undone by pause", c do
    assert :ok = resume(c, 1)
    :ets.insert(c.signals, {:current, {:error, :revoked}})
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
    :ets.insert(c.signals, {:current, :ok})
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
    assert_receive {:closed, :revoked}
    assert :ok = Recovery.withdraw(c.gate, :paused)
    assert {:error, :revoked} = resume(c, 2)
    assert %{reason: :revoked, available?: false, next_step: :reenroll} = Recovery.status(c.gate)
  end

  test "a delayed local revocation is still decisive across suspension and fresh approvals", c do
    assert :ok = resume(c, 5)
    assert :ok = Recovery.withdraw(c.gate, :asleep)

    old = %{
      "available" => false,
      "reason" => "revoked",
      "observed_at_ms" => System.system_time(:millisecond) - 60_000
    }

    assert {:error, :revoked} = Recovery.sample(c.gate, report(c, 2, old))
    assert_receive {:closed, :revoked}
    assert {:error, :revoked} = resume(c, 6, :automatic)
    assert {:error, :revoked} = resume(c, 7)
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
    assert %{reason: :revoked, sequence: 5, next_step: :reenroll} = Recovery.status(c.gate)
  end

  test "a revocation supplied on the resume path cannot be swallowed by absent opt-ins", c do
    assert :ok = resume(c, 1)
    assert :ok = Recovery.withdraw(c.gate, :paused)
    attrs = %{"available" => false, "reason" => "revoked", "owner_resume" => false}
    assert {:error, :revoked} = resume(c, 2, :automatic, attrs)
    assert_receive {:closed, :revoked}
    assert {:error, :revoked} = resume(c, 3)
  end

  test "expiration, rollback and stale epochs close local admission", c do
    {:ok, old} = Journal.checkpoint(c.journal)
    assert :ok = resume(c, 1, :manual, %{"valid_for_ms" => 100})

    for a <- [
          Map.put(c.assignment, "owner_epoch", 2),
          put_in(c.assignment, ["identity", "fence", "runtime_boot_id"], "replacement"),
          Map.put(c.assignment, "deadline_ms", 1)
        ] do
      assert {:error, :not_authorized} = Recovery.authorize(c.guard, a)
    end

    JournalFixture.wait(fn -> Recovery.status(c.gate).reason == :missing_signal end)
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)

    assert {:error, :checkpoint_mismatch} =
             Recovery.resume(c.gate, c.journal, old, report(c, 2), :manual)

    assert {:error, :missing_signal} =
             resume(c, 2, :manual, %{
               "observed_at_ms" => System.system_time(:millisecond) - 10_000
             })

    assert :ok = resume(c, 2)
  end

  test "local loss after reservation prevents engine launch", c do
    assert :ok = resume(c, 1)
    {:ok, ticket} = Journal.admit(c.journal, c.assignment)
    :ets.insert(c.signals, {:current, {:error, :active}})
    parent = self()
    assert {:error, _} = Journal.launch(ticket, fn _ -> send(parent, :launched) end)
    assert JournalFixture.status(c.journal, c.assignment)["execution"] == "refused_before_start"
    refute_received :launched
  end

  test "cancellation and a resumed positive report never discharge possible work", c do
    assert :ok = resume(c, 1)
    parent = self()
    {:ok, ticket} = Journal.admit(c.journal, c.assignment)

    {:ok, _} =
      Journal.launch(ticket, fn active ->
        {:ok, _} = Journal.event(active, :accepted)
        send(parent, :started)

        receive do
          {:ixway_cancel, id} -> send(parent, {:cancel, id})
        end
      end)

    assert_receive :started, 1000
    assert :ok = Recovery.withdraw(c.gate, :active)
    assert_receive {:cancel, id}, 1000
    assert id == c.assignment["attempt_id"]
    assert {:error, :unresolved_hold} = resume(c, 2, :automatic)
    assert {:error, :unresolved_hold} = resume(c, 2)
    assert [%{"attempt_id" => ^id}] = Journal.holds(c.journal)

    assert %{held?: true, available?: false, next_step: :reconcile_attempt} =
             Recovery.status(c.gate)
  end

  test "gate process loss invalidates every admission handle independently of the journal", c do
    assert :ok = resume(c, 1)
    assert :ok = stop_supervised(Recovery)
    assert {:error, :not_authorized} = Recovery.authorize(c.guard, c.assignment)
    assert {:error, :not_authorized} = Journal.admit(c.journal, c.assignment)
  end
end
