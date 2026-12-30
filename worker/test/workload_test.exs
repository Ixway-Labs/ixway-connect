Code.require_file("bridge_helper.exs", __DIR__)

defmodule IxwayWorker.WorkloadTest do
  use ExUnit.Case, async: true
  import IxwayWorker.BridgeFixture
  alias IxwayWorker.Bridge
  alias IxwayWorker.Bridge.Native

  @model "qwen2.5:0.5b"
  @pairs [{2, 3}, {5, 7}, {0, 6}, {8, 8}, {4, 3}, {6, 7}, {2, 2}, {9, 5}, {3, 0}, {7, 4}]
  @first "What is 2 + 3? Reply with only the decimal integer."

  defp user(content), do: %{"role" => "user", "content" => content}

  defp body(text, overrides \\ %{}),
    do: request(Map.merge(%{"messages" => [user(text)]}, overrides))

  defp check(bytes), do: Native.request(bytes, @model, 16, 2048, :synthetic_chat)

  test "accept the ten exact tasks in both response modes within the reviewed envelope" do
    for {a, b} <- @pairs, temperature <- [0, 0.0], cap <- [1, 16] do
      text = "What is #{a} + #{b}? Reply with only the decimal integer."
      fields = %{"max_tokens" => cap, "temperature" => temperature}
      assert {:ok, false} = check(body(text, fields))
      assert {:ok, false} = check(body(text, Map.put(fields, "stream", false)))
      assert {:ok, true} = check(body(text, Map.put(fields, "stream", true)))

      for usage <- [false, true] do
        stream = %{"stream" => true, "stream_options" => %{"include_usage" => usage}}
        assert {:ok, true} = check(body(text, Map.merge(fields, stream)))
      end
    end
  end

  test "the pinned model, bytes and token caps hold even for a wider local binding" do
    bytes = String.pad_trailing(body(@first), 512)
    assert {:ok, false} = check(bytes)
    assert {:error, :unsupported} = check(bytes <> " ")

    assert {:error, :unsupported} =
             Native.request(
               body(@first, %{"max_tokens" => 17}),
               @model,
               17,
               2048,
               :synthetic_chat
             )

    assert {:error, :unsupported} =
             Native.request(
               body(@first, %{"model" => "other"}),
               "other",
               16,
               2048,
               :synthetic_chat
             )

    assert {:error, :unsupported} =
             Native.request(body(@first), @model, 15, 2048, :synthetic_chat)

    assert {:error, :unsupported} = Native.request(body(@first), @model, 16, 256, :synthetic_chat)
    assert {:error, :unsupported} = Native.request(body(@first), @model, 16, 2048, :other)
  end

  test "the original approved bytes, including escapes and spacing, reach the verified socket" do
    ctx = fixture()
    assert {:error, :invalid_binding} = Bridge.for_device(ctx.opts ++ [workload: :native])
    assert {:error, :invalid_binding} = Bridge.new(ctx.opts ++ [workload: :native])
    {:ok, bridge} = Bridge.for_device(ctx.opts)

    bytes =
      ~S| { "mo\u0064el":"qwen2.5:0.5b", "messages":[{"role":"user","content":"What is 2 \u002b 3? Reply with only the decimal integer."}],"max_tokens":8,"temperature":0.0 } |

    engine = origin(ctx, fn socket -> :gen_tcp.send(socket, fixed(reply())) end)
    assert :ok = serve(ctx, bridge, for(<<byte <- bytes>>, do: <<byte>>))
    assert :ok = Task.await(engine)
    assert_received {:arrival, _, ^bytes}
    assert_received {:finish, %{"execution" => "unknown", "delivery" => "complete"}}
    no_more(ctx)
  end

  test "withhold non-task requests before launch, even if the signed assignment fits" do
    ctx = fixture()
    {:ok, bridge} = Bridge.for_device(ctx.opts)
    assistant = %{"role" => "assistant", "content" => "5"}
    system = %{"role" => "system", "content" => "add"}
    repeated = String.replace(body(@first), ~S|"role":|, ~S|"r\u006fle":"user","role":|)

    invalid = [
      request(),
      body(@first <> " "),
      body(String.downcase(@first)),
      body(String.replace(@first, "2 + 3", "3 + 2")),
      repeated,
      request(%{"messages" => [system, user(@first)]}),
      request(%{"messages" => [user(@first), assistant, user(@first)]}),
      request(%{"messages" => [Map.put(user(@first), "name", "other")]}),
      body(@first, %{"workload" => "synthetic_chat"}),
      body(@first, %{"temperature" => 0.1}),
      body(@first, %{"max_tokens" => 1.0}),
      body(@first, %{"stream_options" => %{"include_usage" => true}}),
      body(@first, %{"stream" => true, "stream_options" => %{"include_usage" => 1}})
    ]

    for {bytes, i} <- Enum.with_index(invalid, 1) do
      turn = %{ctx | assignment: next(ctx.assignment, i)}
      assert :ok = serve(turn, bridge, bytes)
      assert_received {:status, code, _}
      assert code in [400, 422]
      assert_received {:finish, %{"execution" => "refused_before_start"} = receipt}
      assert status(turn) == receipt
      assert IxwayWorker.Journal.holds(ctx.journal) == []
      no_more(ctx)
    end
  end
end
