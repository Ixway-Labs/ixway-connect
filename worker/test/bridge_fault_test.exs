Code.require_file("bridge_helper.exs", __DIR__)

defmodule IxwayWorker.BridgeFaultTest do
  use ExUnit.Case, async: true
  import IxwayWorker.BridgeFixture
  alias IxwayWorker.{Bridge, Journal}

  setup do
    fixture()
  end

  @json "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"

  for {label, wire} <- [
        {"no response after handoff", ""},
        {"redirect", "HTTP/1.1 307 Redirect\r\nLocation: http://example.invalid/\r\n\r\n"},
        {"switch protocols", "HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\n\r\n"},
        {"folded header", @json <> " X-Next: value\r\nContent-Length: 1\r\n\r\nA"},
        {"duplicate length", @json <> "Content-Length: 1\r\ncontent-length: 1\r\n\r\nA"},
        {"duplicate type",
         @json <> "content-type: application/json\r\nContent-Length: 1\r\n\r\nA"},
        {"ambiguous framing", @json <> "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"},
        {"unframed body", @json <> "\r\n{}"},
        {"unknown encoding", @json <> "Content-Encoding: gzip\r\nContent-Length: 1\r\n\r\nA"},
        {"wrong media",
         "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1\r\n\r\nA"},
        {"upgrade", @json <> "Connection: Upgrade\r\nContent-Length: 1\r\n\r\nA"},
        {"oversized line", @json <> "X-Test: " <> String.duplicate("a", 4097) <> "\r\n\r\n"},
        {"too many headers", @json <> Enum.map_join(1..65, &"X-#{&1}: a\r\n") <> "\r\n"},
        {"oversized length", @json <> "Content-Length: 32769\r\n\r\n"},
        {"truncated length", @json <> "Content-Length: 500\r\n\r\n{}"},
        {"oversized chunk", @json <> "Transfer-Encoding: chunked\r\n\r\n8001\r\n"},
        {"chunk extension",
         @json <> "Transfer-Encoding: chunked\r\n\r\n2;extra\r\n{}\r\n0\r\n\r\n"},
        {"trailer", @json <> "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX: a\r\n\r\n"},
        {"missing native choices", @json <> "Content-Length: 2\r\n\r\n{}"},
        {"malformed JSON", @json <> "Content-Length: 2\r\n\r\n{?"}
      ] do
    @wire wire
    test "#{label} resets without claiming nonexecution or issuing a retry", ctx do
      origin = origin(ctx, fn socket -> :gen_tcp.send(socket, @wire) end)
      b = bridge(ctx, confirm: fn _, _ -> :completed end)
      assert :ok = serve(ctx, b, request())
      assert :ok = Task.await(origin)
      assert_received {:arrival, _, _}
      assert_received :reset
      refute_received {:status, _, _}
      refute_received {:finish, _}
      assert %{"execution" => "unknown", "delivery" => "none"} = status(ctx)
      assert {:error, _} = Bridge.admit(b, ctx.assignment)
      assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
      no_more(ctx)
    end
  end

  for {label, suffix} <- [
        {"abrupt close", ""},
        {"missing final marker", "0\r\n\r\n"},
        {"truncated chunk", "20\r\na"},
        {"invalid event", "9\r\ndata: x\n\n\r\n0\r\n\r\n"},
        {"premature final marker", "E\r\ndata: [DONE]\n\n\r\n0\r\n\r\n"}
      ] do
    @suffix suffix
    test "partial SSE #{label} leaves only the verified prefix and an unresolved hold", ctx do
      origin =
        origin(ctx, fn socket -> :gen_tcp.send(socket, [sse_head(), chunk(delta()), @suffix]) end)

      b = bridge(ctx)
      assert :ok = serve(ctx, b, request(%{"stream" => true}))
      assert :ok = Task.await(origin)
      prefix = delta()
      assert_received {:arrival, _, _}
      assert_received {:status, 200, _}
      assert_received {:data, ^prefix}
      assert_received :reset
      refute_received {:data, _}
      refute_received {:finish, _}
      assert %{"delivery" => "partial", "execution" => "unknown"} = status(ctx)
      assert {:error, _} = Bridge.admit(b, ctx.assignment)
      no_more(ctx)
    end
  end

  test "even a genuine [DONE] is withheld after broken HTTP termination", ctx do
    origin =
      origin(ctx, fn socket ->
        :gen_tcp.send(socket, [
          sse_head(),
          chunk(stop()),
          chunk(done()),
          "0\r\nX-Trailer: extra\r\n\r\n"
        ])
      end)

    assert :ok = serve(ctx, bridge(ctx), request(%{"stream" => true}))
    assert :ok = Task.await(origin)
    prefix = stop()
    assert_received {:data, ^prefix}
    refute_received {:data, _}
    assert_received :reset
    assert status(ctx)["delivery"] == "partial"
  end

  test "failed transport write resets with the previous acknowledged prefix only", ctx do
    origin =
      origin(ctx, fn socket ->
        :gen_tcp.send(socket, [sse_head(), chunk(delta() <> stop() <> done()), "0\r\n\r\n"])
      end)

    fail = stop()

    assert :ok =
             serve(ctx, bridge(ctx), request(%{"stream" => true}), fn
               {:data, ^fail} -> {:error, :uncertain}
               _ -> :ok
             end)

    assert :ok = Task.await(origin)
    assert_received :reset
    refute_received {:finish, _}
    assert {:ok, _} = await_status(ctx, &(&1["execution"] == "unknown"))
    assert %{"reason" => "disconnected", "delivery" => "partial"} = status(ctx)
    assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
  end

  test "slow transport reader sees one chunk in flight and no unbounded mailbox", ctx do
    content = String.duplicate("z", 80_000)
    response = reply(content)
    turn = %{ctx | assignment: Map.put(ctx.assignment, "max_response_bytes", byte_size(response))}
    b = bridge(ctx, max_response_bytes: byte_size(response))
    origin = origin(ctx, fn socket -> :gen_tcp.send(socket, fixed(response)) end)

    reader =
      Task.async(fn ->
        serve(turn, b, request(), fn
          {:data, _} ->
            receive do
              :credit -> :ok
            after
              3000 -> {:error, :uncertain}
            end

          _ ->
            :ok
        end)
      end)

    chunks =
      for _ <- 1..div(byte_size(response) + 16_383, 16_384) do
        assert_receive {:data, bytes}, 2000
        assert byte_size(bytes) in 1..16_384
        refute_receive {:data, _}, 10
        assert {:message_queue_len, 0} = Process.info(reader.pid, :message_queue_len)
        send(reader.pid, :credit)
        bytes
      end

    assert IO.iodata_to_binary(chunks) == response
    assert :ok = Task.await(reader)
    assert :ok = Task.await(origin)
    assert_received {:finish, %{"delivery" => "complete"}}
  end

  test "control cancellation while the engine is silent interrupts only that attempt", ctx do
    origin = origin(ctx, fn socket -> :gen_tcp.recv(socket, 0, 3000) end)
    b = bridge(ctx)
    reader = Task.async(fn -> serve(ctx, b, request()) end)
    assert_receive {:arrival, _, _}, 2000
    assert {:error, _} = Bridge.admit(b, ctx.assignment)

    assert {:ok, %{"reason" => "cancel_requested"}} =
             Bridge.reconcile(b, :cancel, query(ctx.assignment))

    assert :ok = Task.await(reader)
    assert {:error, :closed} = Task.await(origin)
    assert_received :reset
    refute_received {:finish, _}
    assert %{"execution" => "unknown", "reason" => "cancel_requested"} = status(ctx)
    assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
    no_more(ctx)
  end

  test "withdrawal with a graceful drain admits no new work and lets a committed response finish",
       ctx do
    origin =
      origin(ctx, fn socket ->
        receive do
          :resume -> :gen_tcp.send(socket, fixed(reply()))
        after
          3000 -> :timeout
        end
      end)

    b = bridge(ctx)
    reader = Task.async(fn -> serve(ctx, b, request()) end)
    assert_receive {:arrival, _, _}, 2000
    assert :ok = Journal.withdraw(ctx.journal, :drain)
    assert {:error, :closed} = Bridge.admit(b, next(ctx.assignment, 2))
    send(origin.pid, :resume)
    assert :ok = Task.await(reader)
    assert :ok = Task.await(origin)
    assert_received {:finish, %{"delivery" => "complete", "execution" => "unknown"}}
    no_more(ctx)
  end

  test "the assignment deadline closes the silent socket without releasing custody", ctx do
    a = Map.put(ctx.assignment, "deadline_ms", System.system_time(:millisecond) + 700)
    turn = %{ctx | assignment: a}
    origin = origin(ctx, fn socket -> :gen_tcp.recv(socket, 0, 3000) end)
    assert :ok = serve(turn, bridge(ctx), request())
    assert_received {:arrival, _, _}
    assert_received :reset
    assert {:error, :closed} = Task.await(origin)
    assert status(turn)["execution"] == "unknown"
    assert Journal.holds(ctx.journal) == [query(a)]
    no_more(ctx)
  end

  test "transport owner death closes delivery without authorizing a new attempt", ctx do
    origin = origin(ctx, fn socket -> :gen_tcp.recv(socket, 0, 3000) end)
    b = bridge(ctx)
    reader = spawn(fn -> serve(ctx, b, request()) end)
    assert_receive {:arrival, _, _}, 2000
    Process.exit(reader, :kill)
    assert {:error, :closed} = Task.await(origin)
    assert {:ok, _} = await_status(ctx, &(&1["reason"] == "disconnected"))
    assert {:error, _} = Bridge.admit(b, ctx.assignment)
    assert {:error, :capacity} = Bridge.admit(b, next(ctx.assignment, 2))
    no_more(ctx)
  end

  defp await_status(ctx, predicate, tries \\ 100)
  defp await_status(_, _, 0), do: :timeout

  defp await_status(ctx, predicate, tries) do
    value = status(ctx)

    if predicate.(value) do
      {:ok, value}
    else
      Process.sleep(5)
      await_status(ctx, predicate, tries - 1)
    end
  end
end
