defmodule IxwayWorker.BridgeExchange do
  @moduledoc false

  # A stop-and-wait test exchange. Every callback checks that the original
  # stream owner, never the independent engine process, called it.
  def new(observer, chunks, hooks) do
    ref = make_ref()
    Process.put(ref, chunks)
    %{observer: observer, ref: ref, owner: self(), hooks: hooks}
  end

  def read(exchange) do
    case Process.get(exchange.ref) do
      [] ->
        Process.delete(exchange.ref)
        notify(exchange, :eof)
        :eof

      [bytes | rest] ->
        Process.put(exchange.ref, rest)
        {:ok, bytes}
    end
  end

  def status(exchange, code, headers), do: notify(exchange, {:status, code, headers})

  def write(exchange, bytes) when byte_size(bytes) in 1..16_384,
    do: notify(exchange, {:data, bytes})

  def finish(exchange, outcome), do: notify(exchange, {:finish, outcome})
  def reset(exchange), do: notify(exchange, :reset)

  defp notify(%{owner: owner} = exchange, event) when owner == self() do
    send(exchange.observer, event)
    exchange.hooks.(event)
  end
end

defmodule IxwayWorker.BridgeFixture do
  @moduledoc false
  import ExUnit.Assertions
  import ExUnit.Callbacks

  alias IxwayWorker.{Bridge, BridgeExchange, Journal, Transport.Wire}

  @model "qwen2.5:0.5b"
  @identity %{
    "schema_version" => 2,
    "fence" => %{
      "installation_id" => "lab",
      "device_id" => "device",
      "enrollment_generation" => 1,
      "session_generation" => 1,
      "device_boot_id" => "boot",
      "runtime_id" => "ollama",
      "runtime_boot_id" => "engine",
      "desired_generation" => 1
    },
    "public_key_sha256" => String.duplicate("a", 64),
    "resource_id" => "resource",
    "deployment_id" => "deployment",
    "revision_sha256" => String.duplicate("b", 64),
    "policy_sha256" => String.duplicate("c", 64),
    "evidence_sha256" => String.duplicate("d", 64)
  }

  def fixture(resource \\ "resource") do
    identity =
      @identity
      |> Map.put("resource_id", resource)
      |> put_in(["fence", "device_id"], "device-" <> resource)

    dir =
      Path.join(System.tmp_dir!(), "bridge-" <> Base.url_encode64(:crypto.strong_rand_bytes(15)))

    File.mkdir!(dir)
    File.chmod!(dir, 0o700)
    on_exit(fn -> File.rm_rf!(dir) end)
    path = Path.join(dir, "attempts")
    :ok = Journal.initialize(path)

    journal =
      start_supervised!({Journal, directory: path, authorize: fn _ -> :ok end},
        id: {Journal, resource}
      )

    {:ok, checkpoint} = Journal.checkpoint(journal)
    :ok = Journal.activate(journal, identity, 1, checkpoint)
    {:ok, listener} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false])
    {:ok, port} = :inet.port(listener)
    accepted = start_supervised!({Agent, fn -> nil end}, id: {:accepted, resource})

    opts = [
      journal: journal,
      identity: identity,
      owner_epoch: 1,
      engine_port: port,
      model: @model,
      max_request_bytes: 512,
      max_response_bytes: 32_768,
      max_output_tokens: 16,
      context_tokens: 2048,
      authorize: fn _ -> :ok end,
      verify_socket: fn _, socket ->
        {:ok, {{127, 0, 0, 1}, ^port} = peer} = :inet.peername(socket)
        {:ok, local} = :inet.sockname(socket)
        verify(accepted, {peer, local}, 100)
      end
    ]

    %{
      dir: dir,
      journal: journal,
      listener: listener,
      accepted: accepted,
      port: port,
      opts: opts,
      observer: self(),
      assignment: assignment(identity)
    }
  end

  defp assignment(identity) do
    %{
      "schema_version" => 2,
      "identity" => identity,
      "session_id" => "session",
      "turn_id" => "turn",
      "attempt_id" => "attempt",
      "owner_epoch" => 1,
      "operation" => "chat_completions",
      "deadline_ms" => System.system_time(:millisecond) + 10_000,
      "max_request_bytes" => 512,
      "max_response_bytes" => 32_768,
      "max_output_tokens" => 16
    }
  end

  def next(a, n), do: Map.merge(a, %{"attempt_id" => "attempt-#{n}", "turn_id" => "turn-#{n}"})

  def bridge(ctx, overrides \\ []) do
    {:ok, b} = Bridge.new(Keyword.merge(ctx.opts, overrides))
    b
  end

  def query(a) do
    {:ok, digest} = Wire.digest(a)
    %{"schema_version" => 2, "attempt_id" => a["attempt_id"], "assignment_sha256" => digest}
  end

  def status(ctx) do
    {:ok, outcome} = Bridge.reconcile(bridge(ctx), :status, query(ctx.assignment))
    :ok = Wire.check_receipt(:outcome, outcome, ctx.assignment)
    outcome
  end

  def request(fields \\ %{}) do
    %{
      "model" => @model,
      "messages" => [%{"role" => "user", "content" => "synthetic-text"}],
      "max_tokens" => 16,
      "temperature" => 0
    }
    |> Map.merge(fields)
    |> encode()
  end

  def encode(value), do: IO.iodata_to_binary(:json.encode(value))

  def serve(ctx, bridge, bytes, hooks \\ fn _ -> :ok end) do
    {:ok, handle} = Bridge.admit(bridge, ctx.assignment)
    chunks = if is_binary(bytes), do: [bytes], else: bytes
    exchange = BridgeExchange.new(ctx.observer, chunks, hooks)
    Bridge.serve(handle, exchange, BridgeExchange)
  end

  # The synthetic listener registers a concrete accepted connection before
  # reading. An unregistered process on the same port cannot earn that proof.
  defp verify(_accepted, _pair, 0), do: {:error, :not_owned}

  defp verify(accepted, pair, retries) do
    case Agent.get(accepted, & &1) do
      {^pair, owner} ->
        if Process.alive?(owner), do: :ok, else: {:error, :not_owned}

      _ ->
        Process.sleep(2)
        verify(accepted, pair, retries - 1)
    end
  end

  def origin(ctx, callback) do
    Task.async(fn ->
      {:ok, socket} = :gen_tcp.accept(ctx.listener, 5000)

      try do
        {:ok, local} = :inet.sockname(socket)
        {:ok, peer} = :inet.peername(socket)
        owner = self()
        :ok = Agent.update(ctx.accepted, fn _ -> {{local, peer}, owner} end)
        {headers, bytes} = read_request(socket, "")
        send(ctx.observer, {:arrival, headers, bytes})
        callback.(socket)
      after
        :gen_tcp.close(socket)
      end
    end)
  end

  defp read_request(socket, acc) do
    case :binary.split(acc, "\r\n\r\n") do
      [headers, start] ->
        [_, length] = Regex.run(~r/Content-Length: ([0-9]+)/, headers)
        remaining = String.to_integer(length) - byte_size(start)

        if remaining == 0 do
          {headers, start}
        else
          {:ok, rest} = :gen_tcp.recv(socket, remaining, 3000)
          {headers, start <> rest}
        end

      _ ->
        {:ok, more} = :gen_tcp.recv(socket, 0, 3000)
        read_request(socket, acc <> more)
    end
  end

  def fixed(bytes, status \\ 200, headers \\ "") do
    "HTTP/1.1 #{status} Native\r\nContent-Type: application/json; charset=utf-8\r\n" <>
      headers <> "Content-Length: #{byte_size(bytes)}\r\n\r\n" <> bytes
  end

  def reply(content \\ "synthetic-result") do
    ~s|{"model":"#{@model}", "choices":[{"message":{"role":"assistant","content":"#{content}"},"finish_reason":"stop"}],"signature":"a/b=="}|
  end

  def sse_head,
    do: "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"

  def chunk(data), do: [Integer.to_string(byte_size(data), 16), "\r\n", data, "\r\n"]

  def delta,
    do:
      "data: {\"choices\":[{\"delta\":{\"content\":\"hello 🌞\"},\"finish_reason\":null}],\"signature\":\"a/b==\"}\r\n\r\n"

  def stop, do: "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"
  def done, do: "data: [DONE]\n\n"

  def no_more(ctx) do
    assert {:error, :timeout} = :gen_tcp.accept(ctx.listener, 0)
    refute_received {:arrival, _, _}
  end
end
