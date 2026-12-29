Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.JournalTest do
  use ExUnit.Case, async: false
  import IxwayWorker.JournalFixture
  alias IxwayWorker.{Journal, Transport.Wire}

  setup do
    fixture()
  end

  test "portable digest, default denial, epoch and complete current identity", ctx do
    a = ctx.assignment

    assert Wire.digest(a) ==
             {:ok, "7d2f4b93edc6efe10ffce2b59624f4038dd759644e8e03714466a325e497347e"}

    {:ok, journal} =
      Journal.start_link(directory: ctx.directory, clock: fn -> {1_800_000_000_000, 0} end)

    assert {:error, :closed} = Journal.admit(journal, a)
    activate(journal)
    assert {:error, :invalid_document} = Journal.admit(journal, Map.put(a, "body", "synthetic"))
    assert {:error, :stale_authority} = Journal.admit(journal, Map.put(a, "owner_epoch", 2))
    drift = put_in(a, ["identity", "fence", "runtime_boot_id"], "new-boot")
    assert {:error, :stale_authority} = Journal.admit(journal, drift)
    assert {:error, :not_authorized} = Journal.admit(journal, a)

    assert %{"execution" => "refused_before_start", "reason" => "not_authorized"} =
             status(journal, a)

    assert [] = Journal.holds(journal)
    GenServer.stop(journal)
  end

  test "a service restart or replacement epoch is not authorization", ctx do
    a = ctx.assignment
    journal = open(ctx)
    activate(journal)
    {:ok, before} = Journal.checkpoint(journal)
    {:ok, _ticket} = Journal.admit(journal, a)
    {:ok, after_pending} = Journal.checkpoint(journal)
    GenServer.stop(journal)
    second = open(ctx)
    assert {:error, :closed} = Journal.admit(second, next(a))
    assert {:error, :checkpoint_mismatch} = Journal.activate(second, a["identity"], 2, before)
    assert {:error, :closed} = Journal.admit(second, next(a))
    newer = put_in(a, ["identity", "fence", "session_generation"], 2)
    :ok = Journal.activate(second, newer["identity"], 2, after_pending)
    assert %{"execution" => "unknown", "reason" => "uncertain"} = status(second, a)
    assert Journal.holds(second) == [query(a)]
    assert {:error, :stale_authority} = Journal.admit(second, a)
    assert {:error, :capacity} = Journal.admit(second, next(Map.put(newer, "owner_epoch", 2)))
    {:ok, head} = Journal.checkpoint(second)
    assert {:error, :stale_authority} = Journal.activate(second, a["identity"], 3, head)
    assert {:error, :stale_authority} = Journal.activate(second, newer["identity"], 1, head)
    assert Journal.holds(second) == [query(a)]
  end

  test "at most one claimant, one task and one active physical attempt", ctx do
    a = ctx.assignment
    journal = open(ctx)
    activate(journal)
    calls = for _ <- 1..12, do: Task.async(fn -> Journal.admit(journal, a) end)
    replies = Task.await_many(calls)
    assert [{:ok, ticket}] = Enum.filter(replies, &match?({:ok, _}, &1))
    assert 11 == Enum.count(replies, &(&1 == {:error, :duplicate}))

    assert {:error, :assignment_mismatch} =
             Journal.admit(journal, Map.put(a, "max_output_tokens", 1))

    assert {:error, :turn_conflict} = Journal.admit(journal, Map.put(a, "attempt_id", "alias"))
    observer = self()

    calls =
      for _ <- 1..12 do
        Task.async(fn ->
          Journal.launch(ticket, fn handle ->
            send(observer, {:started, self(), handle})

            receive do
              :done -> send(observer, {:result, Journal.finish(handle, :completed)})
            end
          end)
        end)
      end

    assert [{:ok, pid}] = Task.await_many(calls) |> Enum.filter(&match?({:ok, _}, &1))
    assert_receive {:started, ^pid, handle}
    refute_receive {:started, _, _}, 20
    assert {:error, :stale_handle} = Journal.finish(handle, :completed)
    assert {:error, :invalid_refusal} = Journal.refuse(ticket, :unavailable)
    assert {:error, :capacity} = Journal.admit(journal, next(a))

    assert %{"execution" => "refused_before_start", "reason" => "capacity"} =
             status(journal, next(a))

    assert Journal.holds(journal) == [query(a)]
    send(pid, :done)
    assert_receive {:result, {:ok, %{"execution" => "completed"}}}, 1_000
    assert Journal.holds(journal) == []
    assert {:error, :duplicate} = Journal.admit(journal, a)
    assert {:ok, _} = Journal.admit(journal, next(a, "3"))
  end

  test "disconnect after a prefix preserves the hold and a late receipt is bound to the original",
       ctx do
    a = ctx.assignment
    journal = open(ctx)
    activate(journal)
    {pid, _ticket} = execute(journal, a)
    assert %{"execution" => "accepted"} = event(pid, :accepted)
    assert %{"delivery" => "partial"} = event(pid, :partial)
    assert %{"delivery" => "partial"} = event(pid, :accepted)

    assert %{"execution" => "unknown", "reason" => "disconnected", "delivery" => "partial"} =
             event(pid, :disconnected)

    send(pid, {:event, :complete})
    assert_receive {:event, {:error, :disconnected}}, 1_000

    newer =
      a |> Map.put("owner_epoch", 2) |> put_in(["identity", "fence", "session_generation"], 2)

    activate(journal, newer)
    assert {:error, :assignment_mismatch} = Journal.reconcile(journal, :cancel, query(newer))
    assert {:error, :capacity} = Journal.admit(journal, next(newer))
    assert %{"execution" => "completed", "delivery" => "partial"} = finish(pid, :completed)
    receipt = status(journal, a)
    assert receipt["delivery"] == "partial"
    assert status(journal, a) == receipt
    assert {:ok, %{"execution" => "completed"}} = Journal.reconcile(journal, :cancel, query(a))
    assert Journal.holds(journal) == []
    assert {:ok, _} = Journal.admit(journal, next(newer, "3"))
  end

  test "delivery completion, pause and requesting cancellation never free compute", ctx do
    a = ctx.assignment
    journal = open(ctx, drain_ms: 20)
    activate(journal)
    {pid, _} = execute(journal, a)
    assert %{"execution" => "accepted", "delivery" => "complete"} = event(pid, :complete)
    assert %{"delivery" => "complete"} = event(pid, :partial)
    assert :ok = Journal.withdraw(journal, :drain)
    assert {:error, :closed} = Journal.admit(journal, next(a))
    assert_receive {:cancel, ^pid, "attempt-1"}, 1_000

    assert {:ok, %{"reason" => "cancel_requested"}} =
             Journal.reconcile(journal, :cancel, query(a))

    :ok = Journal.withdraw(journal, :cancel)
    refute_receive {:cancel, _, _}, 20
    assert Journal.holds(journal) == [query(a)]
    assert %{"execution" => "cancelled", "reason" => "confirmed"} = finish(pid, :cancelled)
    assert Journal.holds(journal) == []
  end
end
