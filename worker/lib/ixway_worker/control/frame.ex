defmodule IxwayWorker.Control.Frame do
  @moduledoc false
  @limit 65_536
  @safe 9_007_199_254_740_991
  @uuid ~r/\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/

  @spec take(binary()) :: {:ok, map()} | :more | :error
  def take(buffer) when byte_size(buffer) < 4, do: :more

  def take(<<n::32, bytes::binary>>) when n in 1..@limit and byte_size(bytes) <= n do
    if byte_size(bytes) < n, do: :more, else: decode(bytes)
  end

  # The parent may send another frame only after receiving a reply.
  def take(_), do: :error

  @spec reply(binary(), boolean(), map()) :: binary()
  def reply(id, ok, result) when is_boolean(ok) and is_map(result) do
    bytes = JSON.encode!(%{"v" => 1, "id" => id, "ok" => ok, "body" => result})
    true = byte_size(bytes) in 1..@limit
    <<byte_size(bytes)::32, bytes::binary>>
  end

  defp decode(bytes) do
    decoders = %{
      null: nil,
      object_start: &start(&1, %{}),
      array_start: &start(&1, []),
      object_push: fn key, value, {depth, n, map}
                      when n < 64 and byte_size(key) in 1..128 and not is_map_key(map, key) ->
        {depth, n + 1, Map.put(map, key, value)}
      end,
      object_finish: fn {_, _, obj}, acc -> {obj, acc} end,
      array_push: fn value, {depth, n, items} when n < 128 -> {depth, n + 1, [value | items]} end,
      array_finish: fn {_, _, items}, acc -> {Enum.reverse(items), acc} end,
      integer: fn n when byte_size(n) <= 17 ->
        value = String.to_integer(n)
        true = value in 0..@safe
        value
      end,
      float: fn _ -> throw(:invalid) end
    }

    case :json.decode(bytes, {0, 0, nil}, decoders) do
      {%{"v" => 1, "id" => id, "op" => op, "body" => body} = doc, _, ""}
      when map_size(doc) == 4 and is_binary(id) and byte_size(id) == 36 and
             is_binary(op) and byte_size(op) in 1..24 and is_map(body) ->
        if Regex.match?(@uuid, id), do: {:ok, doc}, else: :error

      _ ->
        :error
    end
  catch
    _, _ -> :error
  end

  defp start({depth, _, _}, items) when depth < 12, do: {depth + 1, 0, items}
end
