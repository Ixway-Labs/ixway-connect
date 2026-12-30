defmodule IxwayWorker.Control.Session do
  @moduledoc false

  alias IxwayWorker.Control.{Identity, Runtime}
  alias IxwayWorker.Transport.Wire

  @derive {Inspect, only: []}
  defstruct [
    :handle,
    :binding,
    :leaf,
    :receipt,
    :expires,
    :nonce,
    :deadline,
    backend: Identity,
    phase: :fresh
  ]

  @type t :: %__MODULE__{}
  @type result :: {:ok, map(), t()} | :stop | :error

  # Set only by the authenticated release's composition root. Never take
  # the module, command names or callbacks from an incoming frame.
  @spec new() :: t()
  def new do
    backend = if Runtime.Host.configured?(Runtime.Release.source()), do: Runtime, else: Identity
    %__MODULE__{deadline: mono() + 300_000, backend: backend}
  end

  @spec open?(t()) :: boolean()
  def open?(state) do
    mono() < state.deadline and
      (is_nil(state.receipt) or
         (now() < state.expires and state.backend.current?(state.handle, state.receipt) == true))
  catch
    _, _ -> false
  end

  @spec close(t()) :: :ok
  def close(%{handle: nil}), do: :ok

  def close(state) do
    state.backend.stop(state.handle)
    :ok
  catch
    _, _ -> :ok
  end

  @spec handle(t(), String.t(), map()) :: result()
  def handle(state, operation, body) when is_map(body) do
    if open?(state), do: step(operation, body, state), else: :error
  catch
    _, _ -> :error
  end

  defp step("stop", body, _) when map_size(body) == 0, do: :stop

  defp step("hello", body, %{phase: :fresh} = s) when map_size(body) == 0 do
    {:ok, %{"version" => 1, "enrollment" => true, "runtime" => s.backend != Identity},
     %{s | phase: :hello}}
  end

  defp step(
         "prepare",
         %{
           "installation_id" => installation,
           "device_id" => device,
           "public_key_sha256" => fingerprint,
           "root" => encoded,
           "server" => server,
           "server_sha256" => pin,
           "ip" => address,
           "port" => port
         } = body,
         %{phase: :hello} = s
       )
       when map_size(body) == 8 and is_list(address) and length(address) in [4, 8] do
    ip = List.to_tuple(address)

    with {:ok, root} <- parse(encoded, 16_384),
         true <- :inet.is_ip_address(ip) and port in 1..65_535,
         true <-
           is_binary(server) and byte_size(server) in 1..128 and
             Regex.match?(~r/\A[a-z0-9][a-z0-9.-]*\z/, server),
         opts = [
           installation_id: installation,
           device_id: device,
           public_key_sha256: fingerprint,
           host: ip,
           server: server,
           server_sha256: pin,
           root: root,
           port: port
         ],
         {:ok, handle} <- s.backend.start(opts) do
      case s.backend.public_key(handle) do
        {:ok, <<4, _::512>> = point} ->
          {:ok, %{"point" => encode(point)},
           %{s | phase: :prepared, handle: handle, binding: {installation, device, fingerprint}}}

        _ ->
          s.backend.stop(handle)
          :error
      end
    else
      _ -> :error
    end
  end

  defp step(
         "certification",
         %{"challenge" => token, "request_sha256" => digest} = body,
         %{phase: :prepared} = s
       )
       when map_size(body) == 2 do
    with true <- s.nonce in [nil, {token, digest}],
         {:ok, signature} <- s.backend.certification(s.handle, token, digest) do
      {:ok, %{"signature" => encode(signature)}, %{s | nonce: {token, digest}}}
    else
      _ -> :error
    end
  end

  defp step(
         "install",
         %{"certificate" => certificate} = body,
         %{phase: :prepared, nonce: nonce} = s
       )
       when map_size(body) == 1 and not is_nil(nonce) do
    with {:ok, der} <- parse(certificate, 4096),
         {:ok, leaf} <- s.backend.install(s.handle, der) do
      {:ok, %{"channel_sha256" => leaf}, %{s | phase: :installed, leaf: leaf, nonce: nil}}
    else
      _ -> :error
    end
  end

  defp step("session", %{"receipt" => receipt} = body, %{phase: :installed} = s)
       when map_size(body) == 1 do
    with :ok <- Wire.validate(:receipt, receipt),
         fence = receipt["fence"],
         true <-
           {fence["installation_id"], fence["device_id"], receipt["public_key_sha256"]} ==
             s.binding,
         true <- receipt["channel_sha256"] == s.leaf,
         time = mono(),
         remaining = receipt["expires_at_ms"] - now(),
         true <- remaining in 1..912_000,
         :ok <- s.backend.accept(s.handle, receipt) do
      status(%{
        s
        | phase: :active,
          receipt: receipt,
          expires: receipt["expires_at_ms"],
          deadline: time + remaining
      })
    else
      _ -> :error
    end
  end

  defp step("status", body, %{phase: :active} = s) when map_size(body) == 0, do: status(s)

  defp step(op, body, %{phase: :active} = s)
       when op in ~w(inventory preview apply load doctor bind sample resume pause drain) do
    with {:ok, reply} when is_map(reply) <- s.backend.operation(s.handle, op, body),
         true <- open?(s) do
      {:ok, reply, s}
    else
      _ -> :error
    end
  end

  defp step(_, _, _), do: :error

  defp status(s) do
    if open?(s),
      do: {:ok, %{"current" => true, "runtime" => s.backend != Identity}, s},
      else: :error
  end

  defp encode(bytes), do: Base.url_encode64(bytes, padding: false)

  defp parse(text, limit) when is_binary(text) and byte_size(text) in 1..21_846 do
    with {:ok, bytes} when byte_size(bytes) <= limit <- Base.url_decode64(text, padding: false),
         ^text <- encode(bytes) do
      {:ok, bytes}
    else
      _ -> :error
    end
  end

  defp parse(_, _), do: :error

  defp mono, do: System.monotonic_time(:millisecond)
  defp now, do: System.system_time(:millisecond)
end
