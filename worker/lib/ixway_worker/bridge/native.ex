defmodule IxwayWorker.Bridge.Native do
  @moduledoc false

  # Inspect the native dialect, then send the original bytes. In particular,
  # never let two parsers disagree over repeated or escaped JSON keys.
  @fields ~w(model messages max_tokens temperature stream stream_options)
  @reasons ~w(stop length)

  def request(bytes, model, limit, context, workload) do
    with {:ok, %{"model" => ^model, "messages" => messages, "max_tokens" => n} = body} <-
           decode(bytes),
         true <- Map.keys(body) -- @fields == [],
         true <- n in 1..limit,
         # The pinned recipe requires an explicit zero. Omitting the field
         # leaves the engine free to apply a different default.
         true <- body["temperature"] in [0, 0.0],
         stream when is_boolean(stream) <- Map.get(body, "stream", false),
         true <- options?(body, stream),
         true <- messages?(messages),
         true <- IxwayWorker.Bridge.Workload.accepts?(workload, body, byte_size(bytes)),
         # Conservative preflight for the reviewed byte-level vocabulary.
         # The coordinator must also approve the pinned template and its
         # actual context budget. Never truncate the supplied conversation.
         true <- byte_size(bytes) + 64 * (length(messages) + 1) + n <= context do
      {:ok, stream}
    else
      {:error, _} -> {:error, :invalid_request}
      _ -> {:error, :unsupported}
    end
  end

  defp options?(%{"stream_options" => %{"include_usage" => flag} = opts}, true),
    do: map_size(opts) == 1 and is_boolean(flag)

  defp options?(body, _), do: not Map.has_key?(body, "stream_options")

  defp messages?([%{"role" => "system"} = first | rest]),
    do: message?(first) and messages?(rest, "user")

  defp messages?(messages), do: messages?(messages, "user")

  defp messages?([], role), do: role == "assistant"

  defp messages?([%{"role" => role} = message | rest], role),
    do: message?(message) and messages?(rest, if(role == "user", do: "assistant", else: "user"))

  defp messages?(_, _), do: false

  defp message?(%{"content" => text} = message) when is_binary(text),
    do: map_size(message) == 2 and String.trim(text) != "" and not String.contains?(text, <<0>>)

  defp message?(_), do: false

  def response(bytes, status, model) do
    case decode(bytes) do
      {:ok, %{"error" => _}} when status >= 400 ->
        :ok

      {:ok, %{"choices" => [%{"message" => message, "finish_reason" => reason}]} = doc}
      when status in 200..299 and reason in @reasons ->
        check!(Map.get(doc, "model", model) == model and valid_reply?(message))

      _ ->
        throw(:invalid_response)
    end
  end

  defp valid_reply?(%{"role" => "assistant", "content" => content} = message),
    do: is_binary(content) and text_only?(message)

  defp valid_reply?(_), do: false

  defp text_only?(message) do
    Enum.all?(~w(tool_calls function_call audio), &(Map.get(message, &1) in [nil, :null]))
  end

  # A final native [DONE] is held until HTTP framing has completed. It
  # cannot be sent as a substitute for an interrupted body.
  def stream(model),
    do: %{model: model, tail: "", parts: [], size: 0, phase: :open, sent: false}

  def feed(%{phase: :done}, _, _), do: throw(:invalid_response)

  # Search only the new bytes and a three-byte overlap. A large event
  # received one byte at a time must not rescan or copy its entire prefix
  # for every packet.
  def feed(state, bytes, emit) do
    buffer = state.tail <> bytes

    case :binary.match(buffer, ["\n\n", "\r\n\r\n", "\n\r\n"]) do
      :nomatch ->
        check!(state.size + byte_size(buffer) <= 65_536)
        n = max(0, byte_size(buffer) - 3)
        <<prefix::binary-size(^n), tail::binary>> = buffer
        parts = if n == 0, do: state.parts, else: [prefix | state.parts]
        %{state | parts: parts, tail: tail, size: state.size + n}

      {pos, len} ->
        n = pos + len
        check!(state.size + n <= 65_536)
        <<prefix::binary-size(^n), rest::binary>> = buffer
        frame = IO.iodata_to_binary(Enum.reverse([prefix | state.parts]))
        phase = event(state, frame)

        if phase == :done do
          check!(rest == "")
          %{state | phase: :done, tail: frame, parts: []}
        else
          emit.(frame, state.sent)
          feed(%{state | phase: phase, tail: "", size: 0, parts: [], sent: true}, rest, emit)
        end
    end
  end

  defp event(state, frame) do
    check!(String.valid?(frame) and not String.contains?(frame, <<0>>))

    frame
    |> :binary.split("\n", [:global])
    |> Enum.flat_map(fn line ->
      line = String.replace_suffix(line, "\r", "")
      check!(not String.contains?(line, "\r"))

      case line do
        "" -> []
        ":" <> _ -> []
        "id:" <> _ -> []
        "event: message" -> []
        "data: " <> data -> [data]
        "data:" <> data -> [data]
        _ -> throw(:invalid_response)
      end
    end)
    |> case do
      [] -> state.phase
      ["[DONE]"] when state.phase == :stopped -> :done
      values -> delta(state, decode(Enum.join(values, "\n")))
    end
  end

  defp delta(%{phase: :open} = state, {:ok, %{"choices" => [%{"delta" => part} = choice]} = doc})
       when is_map(part) do
    check!(Map.get(doc, "model", state.model) == state.model)
    check!(text_only?(part) and Map.get(part, "role", "assistant") == "assistant")

    check!(
      Map.get(part, "content", "") in [nil, :null] or is_binary(Map.get(part, "content", ""))
    )

    case Map.get(choice, "finish_reason") do
      reason when reason in @reasons -> :stopped
      empty when empty in [nil, :null] -> :open
      _ -> throw(:invalid_response)
    end
  end

  defp delta(%{phase: :stopped} = state, {:ok, %{"choices" => [], "usage" => usage} = doc})
       when is_map(usage) do
    check!(Map.get(doc, "model", state.model) == state.model)
    :stopped
  end

  defp delta(_, _), do: throw(:invalid_response)

  def finish(%{phase: :done, tail: frame} = state, emit), do: emit.(frame, state.sent)
  def finish(_, _), do: throw(:invalid_response)

  defp check!(true), do: :ok
  defp check!(_), do: throw(:invalid_response)

  defp decode(bytes) do
    decoders = %{
      object_start: &start(&1, %{}),
      array_start: &start(&1, []),
      object_push: fn key, value, {d, count, obj} when count < 64 and not is_map_key(obj, key) ->
        {d, count + 1, Map.put(obj, key, value)}
      end,
      object_finish: fn {_, _, obj}, acc -> {obj, acc} end,
      array_push: fn value, {d, count, items} when count < 128 ->
        {d, count + 1, [value | items]}
      end,
      array_finish: fn {_, _, items}, acc -> {Enum.reverse(items), acc} end,
      integer: fn n when byte_size(n) <= 20 -> String.to_integer(n) end,
      float: fn n when byte_size(n) <= 32 -> String.to_float(n) end
    }

    case :json.decode(bytes, {0, 0, nil}, decoders) do
      {doc, _, ""} when is_map(doc) -> {:ok, doc}
      _ -> {:error, :invalid_request}
    end
  catch
    _, _ -> {:error, :invalid_request}
  end

  defp start({depth, _, _}, data) when depth < 12, do: {depth + 1, 0, data}
end
