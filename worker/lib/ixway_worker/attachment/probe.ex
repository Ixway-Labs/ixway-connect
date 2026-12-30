defmodule IxwayWorker.Attachment.Probe do
  @moduledoc false

  alias IxwayWorker.Attachment.Recipe

  @ip {127, 0, 0, 1}
  @max 16_384
  @recipe Recipe.pins()
  @load :json.encode(%{
          "model" => @recipe.model,
          "stream" => false,
          "keep_alive" => "1m",
          "options" => %{"num_ctx" => @recipe.context_tokens, "temperature" => 0}
        })
        |> IO.iodata_to_binary()

  # Only the user's explicitly selected default local service may be
  # inspected. No request here can change its configuration or load a model.
  def inspect_default do
    check = fn _ -> :ok end

    case {request(11_434, :version, check), request(11_434, :running, check)} do
      {{:ok, %{"version" => version}}, {:ok, %{"models" => models}}} when is_list(models) ->
        %{
          mode: :inspection_only,
          authority: :none,
          version_matches: version == @recipe.runtime_version,
          shared: models != [],
          reason: :unverified_process
        }

      _ ->
        %{mode: :inspection_only, authority: :none, reason: :unavailable}
    end
  end

  # After an independent fence, a closed connection in TIME_WAIT should not
  # block cleanup. A live listener must still block it. A fresh launch always
  # requests a new, exclusive bind.
  def vacant?(port), do: vacant?(port, :launch)

  def vacant?(port, mode) do
    case :gen_tcp.listen(port, [
           :binary,
           ip: @ip,
           active: false,
           reuseaddr: mode == :fenced_cleanup
         ]) do
      {:ok, socket} ->
        :gen_tcp.close(socket)
        true

      _ ->
        false
    end
  end

  def empty(port, check) do
    with {:ok, %{"version" => v}} when v == @recipe.runtime_version <-
           request(port, :version, check),
         {:ok, %{"models" => [item]}} <- request(port, :tags, check),
         true <- pinned?(item),
         {:ok, %{"models" => []}} <- request(port, :running, check) do
      :ok
    else
      _ -> {:error, :unverified_runtime}
    end
  end

  def load(port, check) do
    with :ok <- empty(port, check),
         {:ok, %{"done" => true, "done_reason" => "load"}} <- request(port, :load, check) do
      resident(port, check)
    else
      _ -> {:error, :load_unconfirmed}
    end
  end

  def resident(port, check, timeout \\ 1500) when timeout in 1..1500 do
    with {:ok, %{"models" => [%{"context_length" => ctx, "size" => size} = item]}} <-
           request(port, :running, check, timeout),
         true <-
           ctx === @recipe.context_tokens and pinned?(item) and is_integer(size) and size > 0 do
      {:ok, size}
    else
      _ -> {:error, :unverified_residency}
    end
  end

  defp pinned?(%{"name" => name, "digest" => d, "details" => %{"quantization_level" => q}} = item) do
    name == @recipe.model and Map.get(item, "model", name) == name and
      d in [@recipe.artifact_sha256, "sha256:" <> @recipe.artifact_sha256] and
      q == @recipe.quantization and is_nil(item["remote_host"]) and is_nil(item["remote_model"])
  end

  defp pinned?(_), do: false

  def socket(port, socket) do
    with {:ok, {@ip, ^port}} <- :inet.peername(socket),
         {:ok, {@ip, peer}} when peer > 0 <- :inet.sockname(socket) do
      {:ok, peer}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  catch
    _, _ -> :error
  end

  defp request(port, action, check) do
    timeout = if action == :load, do: @recipe.deadline_ms, else: 1500
    request(port, action, check, timeout)
  end

  defp request(port, action, check, timeout) do
    stop = mono() + timeout

    case :gen_tcp.connect(
           @ip,
           port,
           [
             :binary,
             active: false,
             packet: :raw,
             buffer: 8192,
             send_timeout: min(timeout, 500),
             send_timeout_close: true
           ],
           min(timeout, 500)
         ) do
      {:ok, socket} ->
        try do
          with {:ok, peer} <- socket(port, socket),
               :ok <- check.(peer),
               true <- mono() < stop,
               :ok <- :gen_tcp.send(socket, message(action, port)),
               {:ok, bytes} <- receive_body(socket, stop, <<>>),
               do: decode(bytes)
        after
          :gen_tcp.close(socket)
        end

      _ ->
        :error
    end
  rescue
    _ -> :error
  end

  defp message(op, port) do
    {line, body} =
      case op do
        :version -> {"GET /api/version", ""}
        :tags -> {"GET /api/tags", ""}
        :running -> {"GET /api/ps", ""}
        :load -> {"POST /api/generate", @load}
      end

    [
      line,
      " HTTP/1.1\r\nHost: 127.0.0.1:",
      Integer.to_string(port),
      "\r\nConnection: close\r\nAccept: application/json\r\n",
      if(body == "",
        do: "",
        else: "Content-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\n"
      ),
      "\r\n",
      body
    ]
  end

  defp receive_body(socket, stop, acc) do
    left = stop - mono()

    if left > 0 and byte_size(acc) <= @max do
      case :gen_tcp.recv(socket, 0, left) do
        {:ok, chunk} -> receive_body(socket, stop, acc <> chunk)
        {:error, :closed} -> {:ok, acc}
        _ -> :error
      end
    else
      :error
    end
  end

  defp decode("HTTP/1.1 200 OK\r\n" <> packet) do
    with [raw, body] when byte_size(raw) < 4096 <- :binary.split(packet, "\r\n\r\n"),
         true <- String.valid?(raw),
         headers = String.split(String.downcase(raw), "\r\n"),
         [length] <- for("content-length:" <> n <- headers, do: String.trim(n)),
         true <- length == Integer.to_string(byte_size(body)),
         true <- Enum.any?(headers, &String.starts_with?(&1, "content-type: application/json")),
         false <-
           Enum.any?(
             headers,
             &String.starts_with?(&1, ["content-encoding:", "transfer-encoding:"])
           ),
         object when is_map(object) <- :json.decode(body) do
      {:ok, object}
    else
      _ -> :error
    end
  end

  defp decode(_), do: :error
  defp mono, do: System.monotonic_time(:millisecond)
end
