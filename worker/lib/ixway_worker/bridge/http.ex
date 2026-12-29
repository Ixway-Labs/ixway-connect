defmodule IxwayWorker.Bridge.HTTP do
  @moduledoc false

  # One fresh connection, one immutable request target, no proxy, discovery,
  # redirect, compression, connection pool or second submission.
  @address {127, 0, 0, 1}
  @chunk 16_384
  @headers 16_384
  @line 4096

  def post(port, request, stream, limit, hooks) do
    options = [
      :inet,
      :binary,
      active: false,
      packet: :raw,
      buffer: @chunk,
      send_timeout_close: true,
      nodelay: true
    ]

    {:ok, socket} = :gen_tcp.connect(@address, port, options, min(hooks.check.(), 1000))

    try do
      :ok = hooks.authorize.(socket)
      :ok = :inet.setopts(socket, send_timeout: min(hooks.check.(), 1000))
      :ok = :gen_tcp.send(socket, request(port, request, stream))

      reader = %{socket: socket, check: hooks.check, buffer: ""}
      {code, headers, reader} = head(reader)
      type = content_type(headers, stream and code < 400)
      framing = framing(headers, limit)
      initial = hooks.head.(code, type)
      {state, reader} = body(reader, framing, hooks.data, initial)
      # Reject bytes already present outside the single promised message.
      "" = reader.buffer
      state
    after
      :gen_tcp.close(socket)
    end
  end

  defp request(port, body, stream) do
    accept = if stream, do: "text/event-stream", else: "application/json"

    [
      "POST /v1/chat/completions HTTP/1.1\r\n",
      "Host: 127.0.0.1:#{port}\r\n",
      "Content-Type: application/json\r\n",
      "Accept: #{accept}\r\n",
      "Connection: close\r\n",
      "Content-Length: #{byte_size(body)}\r\n\r\n",
      body
    ]
  end

  defp head(reader) do
    {status, reader} = line(reader, @line)
    [_, code] = Regex.run(~r/\AHTTP\/1\.1 ([0-9]{3}) [\x20-\x7e]*\z/, status)
    code = String.to_integer(code)
    true = (code in 200..299 and code not in [204, 205, 206]) or code in 400..599
    {headers, reader} = headers(reader, %{}, @headers - byte_size(status) - 2)
    true = Map.get(headers, "content-encoding", "identity") == "identity"
    true = Map.get(headers, "connection", "close") in ["close", "keep-alive"]
    false = Enum.any?(~w(upgrade trailer content-range), &Map.has_key?(headers, &1))
    {code, headers, reader}
  end

  defp headers(reader, fields, remaining) do
    {field, reader} = line(reader, @line)
    remaining = remaining - byte_size(field) - 2
    true = remaining >= 0

    if field == "" do
      {fields, reader}
    else
      [_, name, value] = Regex.run(~r/\A([A-Za-z0-9-]+):([\x20-\x7e\t]*)\z/, field)
      name = String.downcase(name, :ascii)
      false = map_size(fields) >= 64 or Map.has_key?(fields, name)
      value = value |> String.trim() |> String.downcase(:ascii)
      headers(reader, Map.put(fields, name, value), remaining)
    end
  end

  defp content_type(headers, stream) do
    expected = if stream, do: "text/event-stream", else: "application/json"

    case :binary.split(Map.fetch!(headers, "content-type"), ";") do
      [^expected] ->
        expected

      [^expected, parameter] ->
        "charset=utf-8" = String.trim(parameter)
        expected

      _ ->
        throw(:unsupported_media)
    end
  end

  defp framing(headers, limit) do
    case {headers["content-length"], headers["transfer-encoding"]} do
      {length, nil} when is_binary(length) ->
        true = Regex.match?(~r/\A[1-9][0-9]{0,7}\z/, length)
        size = String.to_integer(length)
        true = size <= limit
        {:fixed, size}

      {nil, "chunked"} ->
        {:chunks, limit, 0}

      _ ->
        throw(:invalid_framing)
    end
  end

  defp body(reader, {:fixed, n}, emit, state), do: take(reader, n, emit, state)

  defp body(reader, {:chunks, remaining, count}, emit, state) do
    {length, reader} = line(reader, 8)
    true = Regex.match?(~r/\A[0-9a-fA-F]+\z/, length)
    n = String.to_integer(length, 16)
    true = n <= remaining

    if n == 0 do
      {"", reader} = line(reader, 0)
      {state, reader}
    else
      true = count < 65_536
      {state, reader} = take(reader, n, emit, state)
      {"", reader} = line(reader, 0)
      body(reader, {:chunks, remaining - n, count + 1}, emit, state)
    end
  end

  defp take(reader, 0, _, state), do: {state, reader}

  defp take(%{buffer: ""} = reader, n, emit, state),
    do: take(more(reader), n, emit, state)

  defp take(reader, n, emit, state) do
    size = min(n, byte_size(reader.buffer))
    <<bytes::binary-size(^size), rest::binary>> = reader.buffer
    state = emit.(state, bytes)
    take(%{reader | buffer: rest}, n - size, emit, state)
  end

  defp line(reader, max) do
    case :binary.match(reader.buffer, "\r\n") do
      {pos, 2} when pos <= max ->
        <<value::binary-size(^pos), "\r\n", rest::binary>> = reader.buffer
        {value, %{reader | buffer: rest}}

      :nomatch when byte_size(reader.buffer) <= max + 1 ->
        line(more(reader), max)

      _ ->
        throw(:invalid_line)
    end
  end

  # Keep the socket passive while a transport write awaits credit. Bound
  # cancellation latency even if the engine goes silent between packets.
  defp more(reader) do
    case :gen_tcp.recv(reader.socket, 0, min(50, reader.check.())) do
      {:ok, bytes} when byte_size(bytes) in 1..@chunk ->
        %{reader | buffer: reader.buffer <> bytes}

      {:error, :timeout} ->
        more(reader)

      _ ->
        throw(:incomplete)
    end
  end
end
