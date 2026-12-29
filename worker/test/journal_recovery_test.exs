Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.JournalRecoveryTest do
  use ExUnit.Case, async: false
  import IxwayWorker.JournalFixture
  alias IxwayWorker.Journal

  @moduletag :capture_log

  setup do
    fixture()
  end

  test "authority is checked again after durable handoff before any engine call", ctx do
    permitted = :atomics.new(1, signed: false)
    :atomics.put(permitted, 1, 1)

    observe = fn
      :handoff, :after_directory_sync -> :atomics.put(permitted, 1, 0)
      _, _ -> :ok
    end

    authorize = fn _ ->
      if :atomics.get(permitted, 1) == 1, do: :ok, else: {:error, :not_authorized}
    end

    journal = open(ctx, observe: observe, authorize: authorize)
    activate(journal)
    {:ok, ticket} = Journal.admit(journal, ctx.assignment)
    observer = self()
    assert {:error, :not_authorized} = Journal.launch(ticket, fn _ -> send(observer, :engine) end)
    refute_receive :engine, 10

    assert %{"execution" => "refused_before_start", "reason" => "not_authorized"} =
             status(journal, ctx.assignment)

    assert Journal.holds(journal) == []
  end

  test "owner replacement invalidates pending launch without submitting", ctx do
    journal = open(ctx)
    activate(journal)
    {:ok, ticket} = Journal.admit(journal, ctx.assignment)
    activate(journal, Map.put(ctx.assignment, "owner_epoch", 2))
    observer = self()
    assert {:error, :not_authorized} = Journal.launch(ticket, fn _ -> send(observer, :engine) end)
    refute_receive :engine, 10
    assert Journal.holds(journal) == []
  end

  test "wall clock changes cannot extend an admitted deadline", ctx do
    journal = open(ctx)
    activate(journal)
    a = ctx.assignment
    early = Map.update!(a, "deadline_ms", &(&1 + 300_000))
    assert {:error, :deadline} = Journal.admit(journal, early)
    {:ok, ticket} = Journal.admit(journal, next(a))
    :atomics.add(ctx.clock, 2, 60_000)
    observer = self()
    assert {:error, :deadline} = Journal.launch(ticket, fn _ -> send(observer, :engine) end)
    refute_receive :engine, 10

    assert %{"execution" => "refused_before_start", "reason" => "deadline"} =
             status(journal, next(a))

    assert Journal.holds(journal) == []
  end

  test "an unrelated missing record blocks pending work and needs independent evidence", ctx do
    journal = open(ctx)
    activate(journal)
    a = ctx.assignment
    {:ok, ticket} = Journal.admit(journal, a)
    assert %{"execution" => "unknown", "reason" => "missing_record"} = status(journal, next(a))
    observer = self()
    assert {:error, :capacity} = Journal.launch(ticket, fn _ -> send(observer, :engine) end)
    refute_receive :engine, 10
    assert Journal.holds(journal) == [query(next(a))]

    assert {:error, :verification_required} =
             Journal.verify(journal, query(next(a)), "local-proof")

    assert {:error, :invalid_document} =
             Journal.reconcile(journal, :status, %{"attempt_id" => "x"})

    bad = Map.put(query(next(a)), "assignment_sha256", String.duplicate("0", 64))
    assert {:error, :assignment_mismatch} = Journal.verify(journal, bad, "local-proof")
    assert Journal.holds(journal) == [query(next(a))]
  end

  test "transport death cannot cancel an execution or take its ownership", ctx do
    journal = open(ctx)
    activate(journal)
    observer = self()
    a = ctx.assignment

    {socket, ref} =
      spawn_monitor(fn ->
        {:ok, ticket} = Journal.admit(journal, a)

        Journal.launch(ticket, fn handle ->
          {:ok, _} = Journal.event(handle, :accepted)
          send(observer, {:running, self()})

          receive do
            :finish -> send(observer, {:outcome, Journal.finish(handle, :completed)})
          end
        end)
      end)

    assert_receive {:DOWN, ^ref, :process, ^socket, :normal}, 1_000
    assert_receive {:running, pid}, 1_000
    assert Process.alive?(pid)
    assert %{"execution" => "accepted"} = status(journal, a)
    assert {:error, :live_owner} = Journal.verify(journal, query(a), "wrong-authority")
    assert {:error, :capacity} = Journal.admit(journal, next(a))
    send(pid, :finish)
    assert_receive {:outcome, {:ok, %{"execution" => "completed"}}}, 1_000
    assert Journal.holds(journal) == []
  end

  test "no request, response, callback exception or grant is in the journal", ctx do
    journal = open(ctx)
    activate(journal)
    a = ctx.assignment
    {:ok, ticket} = Journal.admit(journal, a)
    secret = "synthetic-only-callback-payload"

    {:ok, pid} =
      Journal.launch(ticket, fn handle ->
        {:ok, _} = Journal.event(handle, :accepted)
        raise secret
      end)

    wait(fn -> not Process.alive?(pid) end)
    wait(fn -> status(journal, a)["execution"] == "unknown" end)
    bytes = File.read!(Path.join(ctx.directory, "attempts.v1"))

    for value <- [secret, "runtime-boot-1", "session-1", "turn-1", "model-1", "mac-mini"] do
      assert :binary.match(bytes, value) == :nomatch
    end

    assert Journal.holds(journal) == [query(a)]
  end

  test "only matching audited evidence resolves a lost child and never reverses acceptance",
       ctx do
    caller = self()

    verify = fn query, reference ->
      send(caller, {:audited, query, reference})

      case reference do
        "no-start" -> {:ok, :not_started}
        "original-terminal" -> {:ok, :completed}
        _ -> {:error, :not_authorized}
      end
    end

    a = ctx.assignment
    journal = open(ctx, verify: verify)
    activate(journal)
    {pid, _} = execute(journal, a)
    event(pid, :accepted)
    event(pid, :partial)
    Process.exit(pid, :kill)
    wait(fn -> status(journal, a)["execution"] == "unknown" end)
    original = query(a)
    assert {:error, :invalid_document} = Journal.verify(journal, %URI{}, "proof")
    assert {:error, :invalid_reference} = Journal.verify(journal, original, "unexpected/path")
    assert {:error, :terminal_conflict} = Journal.verify(journal, original, "no-start")
    assert_receive {:audited, ^original, "no-start"}
    assert Journal.holds(journal) == [original]
    assert {:ok, receipt} = Journal.verify(journal, original, "original-terminal")
    assert_receive {:audited, ^original, "original-terminal"}
    assert receipt["execution"] == "completed"
    assert receipt["delivery"] == "partial"
    assert status(journal, a) == receipt
    assert {:ok, ^receipt} = Journal.verify(journal, original, "original-terminal")
    assert {:error, :terminal_conflict} = Journal.verify(journal, original, "no-start")
    refute_receive {:audited, _, _}, 10
    assert Journal.holds(journal) == []
  end

  test "an unresolved attempt survives retention sweeps and limit exhaustion", ctx do
    a = ctx.assignment
    journal = open(ctx, limit: 2)
    activate(journal)
    {pid, _} = execute(journal, a)
    event(pid, :accepted)
    send(pid, :stop)
    wait(fn -> status(journal, a)["execution"] == "unknown" end)
    assert {:error, :capacity} = Journal.admit(journal, next(a))
    assert {:error, :ledger_full} = Journal.admit(journal, next(a, "third"))
    :atomics.add(ctx.clock, 1, 86_400_000)
    assert {:ok, 0} = Journal.sweep(journal)
    :atomics.add(ctx.clock, 2, 86_400_000)
    assert {:ok, 1} = Journal.sweep(journal)
    assert {:ok, 0} = Journal.sweep(journal)
    assert Journal.holds(journal) == [query(a)]
    later = next(a, "third") |> Map.update!("deadline_ms", &(&1 + 86_400_000))
    assert {:error, :capacity} = Journal.admit(journal, later)
    assert {:error, :duplicate} = Journal.admit(journal, a)
    assert Journal.holds(journal) == [query(a)]
  end

  test "an unknown hold on one physical budget leaves another available", ctx do
    another = fixture()
    a = ctx.assignment

    b =
      a
      |> next()
      |> Map.put("session_id", "session-B")
      |> put_in(["identity", "resource_id"], "resource-B")
      |> put_in(["identity", "fence", "device_id"], "device-B")

    first = open(ctx)
    second = open(another)
    activate(first)
    activate(second, b)
    {pid, _ticket} = execute(first, a)
    event(pid, :accepted)
    Process.exit(pid, :kill)
    wait(fn -> status(first, a)["execution"] == "unknown" end)
    {active, _} = execute(second, b)
    assert %{"execution" => "completed"} = finish(active, :completed)
    assert Journal.holds(first) == [query(a)]
    assert Journal.holds(second) == []
  end

  test "withdrawal blocks a pending ticket and returns only a bound no-start receipt", ctx do
    journal = open(ctx)
    activate(journal)
    {:ok, ticket} = Journal.admit(journal, ctx.assignment)
    :ok = Journal.withdraw(journal, :cancel)
    observer = self()
    assert {:error, :stale_handle} = Journal.launch(ticket, fn _ -> send(observer, :engine) end)
    refute_receive :engine, 10

    assert %{"execution" => "refused_before_start", "delivery" => "none"} =
             status(journal, ctx.assignment)

    assert {:error, :closed} = Journal.admit(journal, next(ctx.assignment))
    assert Journal.holds(journal) == []
  end
end
