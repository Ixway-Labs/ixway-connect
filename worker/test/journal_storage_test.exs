Code.require_file("journal_helper.exs", __DIR__)

defmodule IxwayWorker.JournalStorageTest do
  use ExUnit.Case, async: false
  import IxwayWorker.JournalFixture
  alias IxwayWorker.Journal

  @moduletag :capture_log

  setup do
    ctx = fixture()

    Map.merge(ctx, %{
      head_file: Path.join(ctx.directory, "attempts.v1"),
      marker: Path.join(ctx.directory, "exclusive")
    })
  end

  defp try_open(ctx) do
    Task.async(fn ->
      Process.flag(:trap_exit, true)
      Journal.start_link(directory: ctx.directory)
    end)
    |> Task.await()
  end

  test "a cold start cannot create, replace or compete with a writer", ctx do
    assert {:error, :already_initialized} = Journal.initialize(ctx.directory)
    journal = open(ctx)
    assert {:error, :writer_unavailable} = try_open(ctx)
    assert File.regular?(ctx.marker)
    {:ok, current} = Journal.checkpoint(journal)
    assert Journal.inspect_head(ctx.directory) == {:ok, current}
    GenServer.stop(journal)
    refute File.exists?(ctx.marker)
    File.rm!(ctx.head_file)
    assert {:error, :recovery_required} = try_open(ctx)
    refute File.exists?(ctx.head_file)
    assert {:error, :already_initialized} = Journal.initialize(ctx.directory)
  end

  test "a stale VM marker requires fencing proof and the exact head", ctx do
    {:ok, checkpoint} = Journal.inspect_head(ctx.directory)
    File.write!(ctx.marker, :crypto.strong_rand_bytes(32))
    File.chmod!(ctx.marker, 0o600)
    assert {:error, :writer_unavailable} = try_open(ctx)
    denied = fn _ -> {:error, :not_fenced} end

    assert {:error, :recovery_required} =
             Journal.release_fenced_writer(ctx.directory, checkpoint, denied)

    stale = %{checkpoint | sequence: 9}

    assert {:error, :recovery_required} =
             Journal.release_fenced_writer(ctx.directory, stale, fn _ -> :ok end)

    assert File.regular?(ctx.marker)

    assert :ok =
             Journal.release_fenced_writer(ctx.directory, checkpoint, fn ^checkpoint -> :ok end)

    refute File.exists?(ctx.marker)
    journal = open(ctx)
    assert {:error, :closed} = Journal.admit(journal, ctx.assignment)
  end

  test "corrupt, incompatible, writable-by-others and linked snapshots fail closed", ctx do
    bytes = File.read!(ctx.head_file)

    for value <- [
          <<>>,
          binary_part(bytes, 0, byte_size(bytes) - 1),
          <<"IXJ", 2, bytes::binary>>,
          bytes <> "changed"
        ] do
      File.write!(ctx.head_file, value)
      assert {:error, :recovery_required} = try_open(ctx)
    end

    File.write!(ctx.head_file, bytes)
    File.chmod!(ctx.head_file, 0o666)
    assert {:error, :recovery_required} = try_open(ctx)
    File.chmod!(ctx.head_file, 0o600)
    backup = ctx.head_file <> ".backup"
    File.ln!(ctx.head_file, backup)
    assert {:error, :recovery_required} = try_open(ctx)
    File.rm!(ctx.head_file)
    File.ln_s!(backup, ctx.head_file)
    assert {:error, :recovery_required} = try_open(ctx)
    assert File.read!(backup) == bytes
  end

  test "old valid storage cannot silently clear holds at runtime or after rollback", ctx do
    journal = open(ctx)
    activate(journal)
    previous = File.read!(ctx.head_file)
    {:ok, ticket} = Journal.admit(journal, ctx.assignment)
    {:ok, checkpoint} = Journal.checkpoint(journal)
    current = File.read!(ctx.head_file)
    File.write!(ctx.head_file, previous)
    observer = self()

    assert {:error, :recovery_required} =
             Journal.launch(ticket, fn _ -> send(observer, :start) end)

    refute_receive :start, 10
    GenServer.stop(journal)
    old = open(ctx)

    assert {:error, :checkpoint_mismatch} =
             Journal.activate(old, ctx.assignment["identity"], 2, checkpoint)

    assert {:error, :closed} = Journal.admit(old, next(ctx.assignment))
    GenServer.stop(old)
    File.write!(ctx.head_file, current)
    restored = open(ctx)

    assert {:error, :stale_authority} =
             Journal.activate(restored, ctx.assignment["identity"], 1, checkpoint)

    :ok = Journal.activate(restored, ctx.assignment["identity"], 2, checkpoint)
    assert Journal.holds(restored) == [query(ctx.assignment)]
    assert %{"execution" => "unknown"} = status(restored, ctx.assignment)

    assert {:error, :capacity} =
             Journal.admit(restored, Map.put(next(ctx.assignment), "owner_epoch", 2))
  end

  test "a failed checkpoint acknowledgement cannot grant a ticket", ctx do
    publish = fn
      %{sequence: 1} -> :ok
      _ -> {:error, :unavailable}
    end

    journal = open(ctx, publish: publish)
    activate(journal)
    assert {:error, :recovery_required} = Journal.admit(journal, ctx.assignment)
    assert {:error, :recovery_required} = Journal.admit(journal, next(ctx.assignment))
    GenServer.stop(journal)
    restarted = open(ctx)
    assert Journal.holds(restarted) == [query(ctx.assignment)]
    assert status(restarted, ctx.assignment)["execution"] == "unknown"
  end

  test "swept completed IDs cannot acquire false no-start evidence from expired assignments",
       ctx do
    journal = open(ctx)
    activate(journal)
    {pid, _} = execute(journal, ctx.assignment)
    assert %{"execution" => "completed"} = finish(pid, :completed)
    advance(ctx, 86_400_001)
    assert {:ok, 1} = Journal.sweep(journal)
    assert {:error, :deadline} = Journal.admit(journal, ctx.assignment)

    assert %{"execution" => "unknown", "reason" => "missing_record"} =
             status(journal, ctx.assignment)

    assert Journal.holds(journal) == [query(ctx.assignment)]
  end
end
