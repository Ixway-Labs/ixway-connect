Code.require_file("bridge_helper.exs", __DIR__)

defmodule IxwayWorker.BridgeTest do
  use ExUnit.Case, async: true
  import IxwayWorker.BridgeFixture
  alias IxwayWorker.{Bridge, BridgeExchange, Journal}

  setup do
    fixture()
  end

  test "buffered native bytes, extensions, order, status and exact fixed destination", ctx do
    body =
      ~S|{ "model":"qwen2.5:0.5b", "messages":[{"role":"system","content":"A"},{"role":"user","content":"This \u2600"},{"role":"assistant","content":"Yes"},{"role":"user","content":"Continue"}],"max_tokens":16,"temperature":0.0,"stream":false }|

    result = reply("answer 🌞")

    origin =
      origin(ctx, fn socket ->
        :gen_tcp.send(socket, fixed(result, 201, "Set-Cookie: discard\r\nX-Extra: discard\r\n"))
      end)

    b = bridge(ctx)
    assert :ok = serve(ctx, b, for(<<c <- body>>, do: <<c>>))
    assert :ok = Task.await(origin)
    assert_received :eof
    assert_received {:arrival, headers, ^body}

    assert headers ==
             "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:#{ctx.port}\r\n" <>
               "Content-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: #{byte_size(body)}"

    assert_received {:status, 201, [{"content-type", "application/json"}]}
    assert_received {:data, ^result}
    assert_received {:finish, outcome}
    assert outcome == status(ctx)
    assert %{"execution" => "unknown", "delivery" => "complete"} = outcome
    assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
    assert {:error, _} = Bridge.admit(b, ctx.assignment)
    assert {:error, :capacity} = Bridge.admit(b, next(ctx.assignment, 1))
    no_more(ctx)
  end

  test "only independently confirmed completion opens capacity for a new turn", ctx do
    proof = :atomics.new(1, [])

    origin =
      origin(ctx, fn socket ->
        :atomics.put(proof, 1, 1)
        :gen_tcp.send(socket, fixed(reply()))
      end)

    b =
      bridge(ctx,
        confirm: fn a, facts ->
          send(ctx.observer, {:proof, a, facts})
          if :atomics.get(proof, 1) == 1, do: :completed
        end
      )

    assert :ok = serve(ctx, b, request())
    assert :ok = Task.await(origin)
    assert_received {:proof, a, %{status: 200, stream: false} = facts}
    assert map_size(facts) == 2
    assert a == ctx.assignment
    assert_received {:finish, %{"execution" => "completed", "delivery" => "complete"}}
    assert Journal.holds(ctx.journal) == []
    assert {:error, _} = Bridge.admit(b, ctx.assignment)
    assert {:ok, _} = Bridge.admit(b, next(ctx.assignment, 1))
  end

  test "fragmented chunked SSE preserves exact payloads and final marker", ctx do
    parts = [
      ": keep-alive\r\n\r\n",
      "id: 1\nevent: message\n" <> delta(),
      stop(),
      "data: {\"choices\":[],\"usage\":{\"completion_tokens\":1}}\n\n",
      done()
    ]

    bytes = Enum.join(parts)

    origin =
      origin(ctx, fn socket ->
        for <<byte <- sse_head()>>, do: :ok = :gen_tcp.send(socket, <<byte>>)
        for <<byte <- bytes>>, do: :ok = :gen_tcp.send(socket, chunk(<<byte>>))
        :gen_tcp.send(socket, "0\r\n\r\n")
      end)

    req = request(%{"stream" => true, "stream_options" => %{"include_usage" => true}})
    assert :ok = serve(ctx, bridge(ctx), req)
    assert :ok = Task.await(origin)
    assert_received {:arrival, headers, ^req}
    assert headers =~ "Accept: text/event-stream"
    assert_received {:status, 200, [{"content-type", "text/event-stream"}]}

    assert Enum.map(parts, fn _ ->
             assert_received {:data, data}
             data
           end) == parts

    assert_received {:finish, %{"delivery" => "complete", "execution" => "unknown"}}
    refute_received :reset
    no_more(ctx)
  end

  for code <- [400, 429, 500, 503] do
    @code code
    test "native #{@code} preserves its response but cannot authorize a retry", ctx do
      body = ~S|{"error":{"message":"synthetic failure"},"extension":"abc"}|
      origin = origin(ctx, fn socket -> :gen_tcp.send(socket, fixed(body, @code)) end)
      b = bridge(ctx, confirm: fn _, _ -> :completed end)
      assert :ok = serve(ctx, b, request(%{"stream" => true}))
      assert :ok = Task.await(origin)
      assert_received {:arrival, _, _}
      assert_received {:status, @code, [{"content-type", "application/json"}]}
      assert_received {:data, ^body}
      assert_received {:finish, %{"execution" => "unknown"}}
      assert {:error, _} = Bridge.admit(b, ctx.assignment)
      no_more(ctx)
    end
  end

  test "binding excludes a supplied destination, identity drift, oversized budgets and expired work",
       ctx do
    for option <- [
          [url: "http://example.invalid/"],
          [path: "/admin"],
          [host: "localhost"],
          [headers: []],
          [engine_port: 1],
          [engine_port: 65536],
          [model: "../admin"],
          [model: "a\r\nHost: elsewhere"],
          [verify_socket: nil],
          [authorize: nil],
          [journal: nil],
          [max_request_bytes: 65_537],
          [max_response_bytes: 1_048_577]
        ] do
      assert {:error, :invalid_binding} = Bridge.new(Keyword.merge(ctx.opts, option))
    end

    assert {:error, :invalid_binding} = Bridge.new(ctx.opts ++ [engine_port: ctx.port])
    b = bridge(ctx)
    a = ctx.assignment

    for invalid <- [
          Map.put(a, "url", "/admin"),
          Map.put(a, "owner_epoch", 2),
          Map.put(a, "operation", "other"),
          Map.put(a, "deadline_ms", 1),
          put_in(a, ["identity", "fence", "runtime_boot_id"], "other"),
          put_in(a, ["identity", "resource_id"], "other"),
          put_in(a, ["identity", "deployment_id"], "other")
        ] do
      assert {:error, _} = Bridge.admit(b, invalid)
    end

    for {key, i} <- Enum.with_index(~w(max_request_bytes max_response_bytes max_output_tokens)) do
      invalid = next(a, i) |> Map.update!(key, &(&1 + 1))
      assert {:error, :unsupported} = Bridge.admit(b, invalid)
      assert %{"execution" => "refused_before_start"} = status(%{ctx | assignment: invalid})
    end

    assert Journal.holds(ctx.journal) == []
    no_more(ctx)
  end

  test "unsupported request bodies have bound no-start proofs without any engine connection",
       ctx do
    valid = :json.decode(request())
    user = hd(valid["messages"])

    invalid = [
      request(%{"model" => "other"}),
      request(%{"stream" => "true"}),
      request(%{"max_tokens" => 0}),
      request(%{"max_tokens" => 17}),
      request(%{"max_tokens" => 1.0}),
      request(%{"temperature" => 1}),
      request(%{"tools" => []}),
      request(%{"tool_choice" => "auto"}),
      request(%{"messages" => []}),
      request(%{"messages" => [user, user]}),
      request(%{"messages" => [%{"role" => "assistant", "content" => "A"}]}),
      request(%{"messages" => [Map.put(user, "content", " ")]}),
      request(%{"messages" => [Map.put(user, "tool_calls", [])]}),
      request(%{
        "messages" => [
          Map.put(user, "content", [
            %{"type" => "image_url", "image_url" => %{"url" => "https://example.invalid"}}
          ])
        ]
      }),
      request(%{"previous_response_id" => "prev"}),
      request(%{"store" => false}),
      request(%{"authorization" => "discard"}),
      request(%{"url" => "/admin"}),
      request(%{"stream_options" => %{"include_usage" => true}}),
      request(%{"stream" => true, "stream_options" => %{"unknown" => true}}),
      encode(Map.delete(valid, "max_tokens")),
      encode(Map.delete(valid, "temperature")),
      String.replace(request(), "\"model\":", ~S|"mod\u0065l":"other","model":|),
      String.replace(request(), "\"role\":", ~S|"role":"system","role":|),
      request() <> "{}",
      "{",
      <<255>>,
      String.duplicate("[", 100) <> String.duplicate("]", 100)
    ]

    for {bytes, index} <- Enum.with_index(invalid) do
      turn = %{ctx | assignment: next(ctx.assignment, index)}
      assert :ok = serve(turn, bridge(ctx), bytes)
      assert_received {:status, code, _}
      assert code in [400, 422]
      assert_received {:data, error}

      assert error in [
               ~S|{"error":{"code":"unsupported"}}|,
               ~S|{"error":{"code":"invalid_request"}}|
             ]

      assert_received {:finish, outcome}
      assert outcome == status(turn)
      assert outcome["execution"] == "refused_before_start"
    end

    assert Journal.holds(ctx.journal) == []
    no_more(ctx)
  end

  test "request, context and response limits never increase during admission", ctx do
    assert :ok = serve(ctx, bridge(ctx, context_tokens: 100), request())
    assert_received {:finish, %{"execution" => "refused_before_start"}}
    turn = %{ctx | assignment: next(ctx.assignment, 1)}
    assert :ok = serve(turn, bridge(ctx), [String.duplicate("a", 500), String.duplicate("a", 13)])
    assert_received :reset
    assert status(turn)["execution"] == "refused_before_start"
    no_more(ctx)
  end

  test "revocation after reservation withholds all input, then safely refuses after complete input",
       ctx do
    revoked = :atomics.new(1, [])
    b = bridge(ctx, authorize: fn _ -> if :atomics.get(revoked, 1) == 0, do: :ok end)
    {:ok, handle} = Bridge.admit(b, ctx.assignment)
    :atomics.put(revoked, 1, 1)
    exchange = BridgeExchange.new(self(), [request()], fn _ -> :ok end)
    assert :ok = Bridge.serve(handle, exchange, BridgeExchange)
    assert_received :reset
    refute_received :eof
    assert status(ctx)["execution"] == "refused_before_start"
    :atomics.put(revoked, 1, 0)
    turn = %{ctx | assignment: next(ctx.assignment, 1)}

    assert :ok =
             serve(turn, b, request(), fn
               :eof -> :atomics.put(revoked, 1, 1)
               _ -> :ok
             end)

    assert_received {:status, 403, _}
    assert_received {:finish, %{"execution" => "refused_before_start"}}
    no_more(ctx)
  end

  test "failed ownership proof closes a connected socket before any HTTP bytes", ctx do
    listener =
      Task.async(fn ->
        {:ok, socket} = :gen_tcp.accept(ctx.listener, 3000)
        :gen_tcp.recv(socket, 0, 3000)
      end)

    b =
      bridge(ctx,
        verify_socket: fn assignment, socket ->
          send(ctx.observer, {:checked, assignment, :inet.peername(socket)})
          ctx.opts[:verify_socket].(assignment, socket)
        end
      )

    assert :ok = serve(ctx, b, request())
    assert_received {:checked, a, {:ok, {{127, 0, 0, 1}, port}}}
    assert a == ctx.assignment and port == ctx.port
    assert_received :reset
    assert {:error, :closed} = Task.await(listener)
    assert status(ctx)["execution"] == "unknown"
    assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
    no_more(ctx)
  end

  for mode <- [:cancel, :drain] do
    @mode mode
    test "#{mode} between reservation and data receipt prevents even the first read", ctx do
      b = bridge(ctx)
      {:ok, handle} = Bridge.admit(b, ctx.assignment)

      case @mode do
        :cancel -> assert {:ok, _} = Bridge.reconcile(b, :cancel, query(ctx.assignment))
        :drain -> assert :ok = Journal.withdraw(ctx.journal, :drain)
      end

      exchange = BridgeExchange.new(self(), [request()], fn _ -> :ok end)
      assert :ok = Bridge.serve(handle, exchange, BridgeExchange)
      assert_received :reset
      refute_received :eof
      assert status(ctx)["execution"] == "refused_before_start"
      no_more(ctx)
    end
  end

  test "a denier or failed callback cannot disclose request data or claim completion", ctx do
    denied = bridge(ctx, authorize: fn _ -> raise "synthetic failure" end)
    assert {:error, :not_authorized} = Bridge.admit(denied, ctx.assignment)
    assert status(ctx)["execution"] == "refused_before_start"
    no_more(ctx)

    turn = %{ctx | assignment: next(ctx.assignment, 1)}
    b = bridge(ctx, confirm: fn _, _ -> throw(:missing_proof) end)
    origin = origin(ctx, fn socket -> :gen_tcp.send(socket, fixed(reply())) end)
    assert :ok = serve(turn, b, request())
    assert :ok = Task.await(origin)
    assert_received {:finish, %{"execution" => "unknown", "delivery" => "complete"} = outcome}
    refute inspect(outcome) =~ "synthetic"
    refute inspect(b) =~ "qwen"

    for path <- Path.wildcard(Path.join(ctx.dir, "**/*"), match_dot: true), File.regular?(path) do
      contents = File.read!(path)
      refute contents =~ "synthetic-text"
      refute contents =~ "synthetic-result"
    end
  end

  test "even a one-byte response budget can deliver the proven refusal", ctx do
    turn = %{ctx | assignment: Map.put(ctx.assignment, "max_response_bytes", 1)}
    assert :ok = serve(turn, bridge(ctx), request(%{"model" => "unsupported"}))
    assert_received {:status, 422, _}
    refute_received {:data, _}
    assert_received {:finish, %{"execution" => "refused_before_start"}}
    no_more(ctx)
  end

  test "chunked JSON compacts tiny reads without changing bytes", ctx do
    response = reply(String.duplicate("a", 4100))

    origin =
      origin(ctx, fn socket ->
        wire = for <<byte <- response>>, do: chunk(<<byte>>)

        :gen_tcp.send(socket, [
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
          wire,
          "0\r\n\r\n"
        ])
      end)

    assert :ok = serve(ctx, bridge(ctx), request())
    assert :ok = Task.await(origin)
    assert_received {:data, ^response}
    assert_received {:finish, %{"execution" => "unknown", "delivery" => "complete"}}
  end

  test "the engine model and text-only reply must match before buffered delivery", ctx do
    bad = String.replace(reply(), "qwen2.5:0.5b", "other")
    origin = origin(ctx, fn socket -> :gen_tcp.send(socket, fixed(bad)) end)
    assert :ok = serve(ctx, bridge(ctx), request())
    assert :ok = Task.await(origin)
    assert_received :reset
    refute_received {:data, _}
    assert %{"execution" => "unknown", "delivery" => "none"} = status(ctx)
  end

  test "a held resource blocks its own new work while an unrelated device progresses", ctx do
    other = fixture("unrelated")
    assignment = other.assignment |> next(2) |> Map.put("session_id", "other-session")
    other = %{other | assignment: assignment}
    first = origin(ctx, fn _ -> :ok end)
    assert :ok = serve(ctx, bridge(ctx), request())
    assert :ok = Task.await(first)
    assert_received {:arrival, _, _}
    assert_received :reset

    second = origin(other, fn socket -> :gen_tcp.send(socket, fixed(reply("independent"))) end)
    assert :ok = serve(other, bridge(other), request())
    assert :ok = Task.await(second)
    assert_received {:arrival, _, _}
    assert_received {:finish, %{"delivery" => "complete", "attempt_id" => "attempt-2"}}

    assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
    assert {:error, :capacity} = Bridge.admit(bridge(ctx), next(ctx.assignment, 3))
    no_more(ctx)
    no_more(other)
  end

  test "cancellation during connection verification prevents HTTP disclosure", ctx do
    listener =
      Task.async(fn ->
        {:ok, socket} = :gen_tcp.accept(ctx.listener, 3000)
        :gen_tcp.recv(socket, 0, 3000)
      end)

    b =
      bridge(ctx,
        verify_socket: fn _, _ ->
          send(ctx.observer, {:verify, self()})

          receive do
            :continue -> :ok
          after
            3000 -> :timeout
          end
        end
      )

    task = Task.async(fn -> serve(ctx, b, request()) end)
    assert_receive {:verify, verifier}, 2000

    assert {:ok, %{"reason" => "cancel_requested"}} =
             Bridge.reconcile(b, :cancel, query(ctx.assignment))

    send(verifier, :continue)
    assert :ok = Task.await(task)
    assert {:error, :closed} = Task.await(listener)
    assert_received :reset
    assert Journal.holds(ctx.journal) == [query(ctx.assignment)]
    no_more(ctx)
  end
end
