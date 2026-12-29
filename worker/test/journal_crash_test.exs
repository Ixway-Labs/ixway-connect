Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.JournalCrashTest do
  use ExUnit.Case, async: false
  import IxwayWorker.JournalFixture
  alias IxwayWorker.Journal

  @moduletag :capture_log
  @operations [
    :activate,
    :pending,
    :handoff,
    :event,
    :finish,
    :cancel,
    :refuse,
    :owner_lost,
    :missing,
    :verify,
    :sweep
  ]
  @cuts [
    :before_write,
    :after_write,
    :after_file_sync,
    :after_rename,
    :after_directory_sync,
    :after_publish
  ]

  setup do
    ctx = fixture()
    {:ok, initial} = Journal.inspect_head(ctx.directory)
    witness = start_supervised!({Agent, fn -> initial end})
    Map.merge(ctx, %{witness: witness, counts: :atomics.new(2, signed: false)})
  end

  for operation <- @operations, cut <- @cuts do
    @tag operation: operation, cut: cut
    test "#{operation} crash #{cut} never authorizes a replay", ctx do
      scenario(ctx)
    end
  end

  defp scenario(ctx) do
    caller = self()
    target = {ctx.operation, ctx.cut}

    observe = fn operation, stage ->
      if target == {operation, stage} do
        send(caller, {:crash, target})
        Process.exit(self(), :kill)
      end

      :ok
    end

    journal =
      open(ctx,
        observe: observe,
        publish: fn head -> Agent.update(ctx.witness, fn _ -> head end) end,
        verify: fn _query, _ref -> {:ok, :completed} end
      )

    ref = Process.monitor(journal)
    trigger(ctx.operation, journal, ctx)
    assert_receive {:crash, ^target}, 2_000
    assert_receive {:DOWN, ^ref, :process, ^journal, :killed}, 2_000
    wait(fn -> not File.exists?(Path.join(ctx.directory, "exclusive")) end)
    restarted = open(ctx)
    assert {:error, :closed} = Journal.admit(restarted, ctx.assignment)
    {:ok, checkpoint} = Journal.checkpoint(restarted)
    independent = Agent.get(ctx.witness, & &1)

    if ctx.cut in [:after_rename, :after_directory_sync] do
      assert checkpoint.sequence == independent.sequence + 1

      assert {:error, :checkpoint_mismatch} =
               Journal.activate(restarted, ctx.assignment["identity"], 2, independent)

      assert {:error, :closed} = Journal.admit(restarted, next(ctx.assignment))
    else
      assert checkpoint == independent
    end

    visible = ctx.cut in [:after_rename, :after_directory_sync, :after_publish]
    check_result(ctx, restarted, visible)

    expected_starts =
      if ctx.operation in [:event, :finish, :cancel, :owner_lost, :verify], do: 1, else: 0

    assert :atomics.get(ctx.counts, 1) == expected_starts
    assert :atomics.get(ctx.counts, 2) == if(ctx.operation == :finish, do: 1, else: 0)
  end

  defp check_result(%{operation: :activate}, journal, _visible) do
    assert Journal.holds(journal) == []
  end

  defp check_result(%{operation: :sweep} = ctx, journal, visible) do
    assert Journal.holds(journal) == []

    if visible do
      assert %{"execution" => "unknown", "reason" => "missing_record"} =
               status(journal, ctx.assignment)

      assert Journal.holds(journal) == [query(ctx.assignment)]
    else
      assert %{"execution" => "refused_before_start"} = status(journal, ctx.assignment)
    end
  end

  defp check_result(ctx, journal, visible) do
    receipt = status(journal, ctx.assignment)

    cond do
      visible and ctx.operation in [:finish, :verify] ->
        assert receipt["execution"] == "completed"
        assert Journal.holds(journal) == []

      visible and ctx.operation == :refuse ->
        assert receipt["execution"] == "refused_before_start"
        assert Journal.holds(journal) == []

      true ->
        assert receipt["execution"] == "unknown"
        assert Journal.holds(journal) == [query(ctx.assignment)]
    end

    # Explicitly simulate independent review of the entire recovered head.
    # A reviewed new epoch still cannot erase outstanding work.
    replacement = Map.put(ctx.assignment, "owner_epoch", 2)
    activate(journal, replacement)
    assert {:error, :assignment_mismatch} = Journal.admit(journal, replacement)

    if receipt["execution"] == "unknown" do
      assert {:error, :capacity} = Journal.admit(journal, next(replacement))
      assert Journal.holds(journal) == [query(ctx.assignment)]
    end
  end

  defp trigger(:activate, journal, ctx) do
    {:ok, checkpoint} = Journal.checkpoint(journal)
    Journal.activate(journal, ctx.assignment["identity"], 1, checkpoint)
  end

  defp trigger(operation, journal, ctx) do
    activate(journal)
    a = ctx.assignment

    case operation do
      :pending ->
        Journal.admit(journal, a)

      :missing ->
        Journal.reconcile(journal, :status, query(a))

      :refuse ->
        {:ok, ticket} = Journal.admit(journal, a)
        Journal.refuse(ticket, :unavailable)

      :sweep ->
        {:ok, ticket} = Journal.admit(journal, a)
        {:ok, _} = Journal.refuse(ticket, :unavailable)
        advance(ctx, 86_400_001)
        Journal.sweep(journal)

      other ->
        run(other, journal, ctx)
    end
  end

  defp run(operation, journal, ctx) do
    {:ok, ticket} = Journal.admit(journal, ctx.assignment)
    caller = self()

    Journal.launch(ticket, fn handle ->
      :atomics.add(ctx.counts, 1, 1)
      Journal.event(handle, :accepted)
      send(caller, :accepted)

      case operation do
        :finish ->
          :atomics.add(ctx.counts, 2, 1)
          Journal.finish(handle, :completed)

        :cancel ->
          receive do
            {:ixway_cancel, _id} -> :ok
          end

        _ ->
          :ok
      end
    end)

    case operation do
      :cancel ->
        assert_receive :accepted, 1_000
        Journal.reconcile(journal, :cancel, query(ctx.assignment))

      :verify ->
        assert_receive :accepted, 1_000
        wait(fn -> status(journal, ctx.assignment)["execution"] == "unknown" end)
        Journal.verify(journal, query(ctx.assignment), "reviewed-result")

      _ ->
        :ok
    end
  end
end
