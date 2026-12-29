defmodule IxwayWorker.JournalFixture do
  @moduledoc false

  import ExUnit.Assertions
  import ExUnit.Callbacks

  alias IxwayWorker.{Journal, Transport.Wire}

  # Portable serving contract v2. All values are synthetic.
  @assignment :json.decode(~S"""
              {
                "schema_version": 2,
                "identity": {
                  "schema_version": 2,
                  "fence": {
                    "installation_id": "ixway-home",
                    "device_id": "mac-mini",
                    "enrollment_generation": 1,
                    "session_generation": 1,
                    "device_boot_id": "device-boot-1",
                    "runtime_id": "ollama",
                    "runtime_boot_id": "runtime-boot-1",
                    "desired_generation": 1
                  },
                  "public_key_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  "resource_id": "mac-unified",
                  "deployment_id": "model-1",
                  "revision_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                  "policy_sha256": "141a3abe5b12fdc74c8d51f47862adf7d562eef44ec515cfdfef4093f56211dd",
                  "evidence_sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                },
                "session_id": "session-1",
                "turn_id": "turn-1",
                "attempt_id": "attempt-1",
                "owner_epoch": 1,
                "operation": "chat_completions",
                "deadline_ms": 1800000060000,
                "max_request_bytes": 4194304,
                "max_response_bytes": 16777216,
                "max_output_tokens": 2048
              }
              """)
  @now 1_800_000_000_000

  def fixture do
    parent =
      Path.join(
        System.tmp_dir!(),
        "ixway-journal-" <> Base.url_encode64(:crypto.strong_rand_bytes(15))
      )

    File.mkdir!(parent)
    File.chmod!(parent, 0o700)
    on_exit(fn -> File.rm_rf!(parent) end)
    directory = Path.join(parent, "attempts")
    :ok = Journal.initialize(directory)
    clock = :atomics.new(2, signed: true)
    :atomics.put(clock, 1, @now)
    %{directory: directory, clock: clock, assignment: @assignment}
  end

  def open(ctx, opts \\ []) do
    defaults = [
      directory: ctx.directory,
      authorize: fn _ -> :ok end,
      clock: fn -> {:atomics.get(ctx.clock, 1), :atomics.get(ctx.clock, 2)} end
    ]

    {:ok, journal} = Journal.start_link(Keyword.merge(defaults, opts))
    Process.unlink(journal)
    on_exit(fn -> if Process.alive?(journal), do: GenServer.stop(journal) end)
    journal
  end

  def activate(journal, document \\ @assignment) do
    {:ok, checkpoint} = Journal.checkpoint(journal)
    :ok = Journal.activate(journal, document["identity"], document["owner_epoch"], checkpoint)
  end

  def query(assignment) do
    {:ok, sha} = Wire.digest(assignment)
    %{"schema_version" => 2, "attempt_id" => assignment["attempt_id"], "assignment_sha256" => sha}
  end

  def status(journal, assignment) do
    {:ok, result} = Journal.reconcile(journal, :status, query(assignment))
    :ok = Wire.check_receipt(:outcome, result, assignment)
    result
  end

  def next(assignment, suffix \\ "2") do
    Map.merge(assignment, %{"attempt_id" => "attempt-" <> suffix, "turn_id" => "turn-" <> suffix})
  end

  def advance(ctx, elapsed) do
    :atomics.add(ctx.clock, 1, elapsed)
    :atomics.add(ctx.clock, 2, elapsed)
  end

  def wait(fun, remaining \\ 300)
  def wait(fun, 0), do: assert(fun.())

  def wait(fun, remaining) do
    unless fun.() do
      Process.sleep(5)
      wait(fun, remaining - 1)
    end
  end

  def execute(journal, assignment) do
    {:ok, ticket} = Journal.admit(journal, assignment)
    observer = self()
    {:ok, pid} = Journal.launch(ticket, fn handle -> control(observer, handle) end)
    {pid, ticket}
  end

  defp control(observer, handle) do
    send(observer, {:running, self(), handle})
    loop(observer, handle)
  end

  defp loop(observer, handle) do
    receive do
      {:event, event} ->
        send(observer, {:event, Journal.event(handle, event)})
        loop(observer, handle)

      {:finish, result} ->
        send(observer, {:finished, Journal.finish(handle, result)})

      {:ixway_cancel, id} ->
        send(observer, {:cancel, self(), id})
        loop(observer, handle)

      :stop ->
        :ok
    end
  end

  def event(pid, kind) do
    send(pid, {:event, kind})
    assert_receive {:event, {:ok, receipt}}, 1_000
    receipt
  end

  def finish(pid, kind) do
    send(pid, {:finish, kind})
    assert_receive {:finished, {:ok, receipt}}, 1_000
    receipt
  end
end
