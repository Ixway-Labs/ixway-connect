defmodule IxwayWorker.Bridge do
  @moduledoc """
  One text-only Chat Completions turn on a verified local engine.

  Construct the bridge from trusted local configuration. Pass admit/2,
  serve/2 and reconcile/3 as the corresponding callbacks to Transport.
  Every link for a physical resource must share the same durable Journal.
  This module starts no listener and has no retry, fallback or discovery.

  The coordinator must freshly check consent, ownership, runtime and model
  pins, context, lease and capacity via authorize/1 and in the journal. The
  verify_socket/2 callback must match the connected socket to an accepted
  connection in the approved engine before any request bytes are disclosed.
  Neither a port number nor a well-formed assignment establishes ownership.

  Optional confirm/2 may return :completed only with independent physical
  termination evidence for this attempt. A successful HTTP response alone
  leaves a hold. Reconcile unresolved work by its original ID and digest.
  """

  alias IxwayWorker.{Journal, Transport}
  alias IxwayWorker.Bridge.{Engine, Native, Pipe}
  alias IxwayWorker.Transport.Wire

  @keys ~w(journal identity owner_epoch engine_port model max_request_bytes max_response_bytes
           max_output_tokens context_tokens authorize verify_socket confirm)a
  @derive {Inspect, only: []}
  defstruct @keys ++ [workload: :native]

  @opaque t :: %__MODULE__{}
  @opaque handle :: %{bridge: t(), ticket: Journal.ticket(), deadline: integer()}

  @doc "Bind a single verified local deployment to a numeric loopback port."
  @spec new(keyword()) :: {:ok, t()} | {:error, :invalid_binding}
  def new(options) do
    with true <- Keyword.keyword?(options),
         true <- Keyword.keys(options) -- @keys == [],
         options = Keyword.put_new(options, :confirm, fn _, _ -> :unknown end),
         bridge = struct!(__MODULE__, options),
         true <- valid?(bridge) do
      {:ok, bridge}
    else
      _ -> {:error, :invalid_binding}
    end
  end

  @doc """
  Bind a device to the pinned synthetic workload. The request body and
  transport assignment cannot select or relax this local restriction.
  """
  @spec for_device(keyword()) :: {:ok, t()} | {:error, :invalid_binding}
  def for_device(options) do
    with {:ok, bridge} <- new(options) do
      {:ok, %{bridge | workload: :synthetic_chat}}
    end
  end

  defp valid?(b) do
    is_pid(b.journal) and node(b.journal) == node() and
      Wire.validate(:identity, b.identity) == :ok and b.owner_epoch in 1..9_007_199_254_740_991 and
      b.engine_port in 1024..65_535 and is_binary(b.model) and
      Regex.match?(
        ~r/\A[A-Za-z0-9][A-Za-z0-9._-]{0,79}(:[A-Za-z0-9][A-Za-z0-9._-]{0,47})?\z/,
        b.model
      ) and
      b.max_request_bytes in 1..65_536 and b.max_response_bytes in 1..1_048_576 and
      b.max_output_tokens in 1..8192 and b.context_tokens in 1..262_144 and
      b.context_tokens > b.max_output_tokens and is_function(b.authorize, 1) and
      is_function(b.verify_socket, 2) and is_function(b.confirm, 2)
  end

  @doc "Check the exact authenticated assignment and reserve its owner before content transfer."
  @spec admit(t(), map()) :: {:ok, handle()} | {:error, atom()}
  def admit(%__MODULE__{} = bridge, assignment) do
    with :ok <- Wire.validate(:assignment, assignment),
         true <- assignment["identity"] === bridge.identity,
         true <- assignment["owner_epoch"] === bridge.owner_epoch,
         ms when ms in 1..300_000 <- assignment["deadline_ms"] - now(),
         deadline = mono() + ms,
         {:ok, ticket} <- Journal.admit(bridge.journal, assignment) do
      handle = %{bridge: bridge, ticket: ticket, deadline: deadline}

      case authorize(handle) do
        :ok ->
          {:ok, handle}

        {:error, reason} = error ->
          Journal.refuse(ticket, reason)
          error
      end
    else
      {:error, _} = error -> error
      _ -> {:error, :not_authorized}
    end
  end

  @doc "Query or request cancellation without fabricating an execution outcome."
  @spec reconcile(t(), :status | :cancel, map()) :: Journal.receipt()
  def reconcile(%__MODULE__{} = bridge, operation, query),
    do: Journal.reconcile(bridge.journal, operation, query)

  @doc "Consume one accepted exchange in its original transport owner."
  @spec serve(handle(), Transport.Exchange.t()) :: :ok
  def serve(handle, exchange), do: serve(handle, exchange, Transport)

  @doc false
  def serve(handle, exchange, transport) do
    previous = Process.flag(:sensitive, true)

    try do
      with :ok <- authorize(handle),
           :ok <- pending(handle.ticket),
           {:ok, bytes} <- read(handle, exchange, transport, "") do
        submit(handle, bytes, exchange, transport)
      else
        {:error, reason} ->
          Journal.refuse(handle.ticket, reason)
          transport.reset(exchange)
      end
    catch
      _, _ -> transport.reset(exchange)
    after
      Process.flag(:sensitive, previous)
    end
  end

  # The control lane may already have cancelled or withdrawn this
  # reservation while its data stream was being accepted.
  @doc false
  @spec pending(Journal.ticket()) :: :ok | {:error, :not_authorized}
  def pending(ticket) do
    {:ok, digest} = Wire.digest(ticket.assignment)

    query = %{
      "schema_version" => 2,
      "attempt_id" => ticket.assignment["attempt_id"],
      "assignment_sha256" => digest
    }

    with [^query] <- Journal.holds(ticket.journal),
         {:ok, %{"execution" => "unknown", "reason" => "pending"}} <-
           Journal.reconcile(ticket.journal, :status, query) do
      :ok
    else
      _ -> {:error, :not_authorized}
    end
  end

  defp read(handle, exchange, transport, bytes) do
    limit = handle.ticket.assignment["max_request_bytes"]

    case remaining(handle) > 0 && transport.read(exchange) do
      {:ok, chunk}
      when byte_size(chunk) in 1..16_384 and byte_size(bytes) + byte_size(chunk) <= limit ->
        read(handle, exchange, transport, bytes <> chunk)

      :eof ->
        {:ok, bytes}

      false ->
        {:error, :deadline}

      _ ->
        {:error, :invalid_request}
    end
  end

  defp submit(handle, bytes, exchange, transport) do
    b = handle.bridge
    limit = handle.ticket.assignment["max_output_tokens"]

    with {:ok, stream} <- Native.request(bytes, b.model, limit, b.context_tokens, b.workload),
         :ok <- authorize(handle) do
      owner = self()
      ref = make_ref()

      case Journal.launch(handle.ticket, fn active ->
             Engine.run(handle, active, owner, ref, bytes, stream)
           end) do
        {:ok, pid} -> Pipe.forward(handle, pid, ref, exchange, transport)
        _ -> transport.reset(exchange)
      end
    else
      {:error, reason} -> reject(handle, reason, exchange, transport)
    end
  end

  defp reject(handle, reason, exchange, transport) do
    status =
      case reason do
        :invalid_request -> 400
        :unsupported -> 422
        :deadline -> 408
        _ -> 403
      end

    error = IO.iodata_to_binary(:json.encode(%{"error" => %{"code" => Atom.to_string(reason)}}))

    with {:ok, outcome} <- Journal.refuse(handle.ticket, reason),
         :ok <- transport.status(exchange, status, [{"content-type", "application/json"}]),
         :ok <- write_error(handle, transport, exchange, error),
         :ok <- transport.finish(exchange, outcome) do
      :ok
    else
      _ -> transport.reset(exchange)
    end
  end

  defp write_error(handle, transport, exchange, error) do
    if byte_size(error) <= handle.ticket.assignment["max_response_bytes"],
      do: transport.write(exchange, error),
      else: :ok
  end

  @doc false
  def authorize(%{bridge: b, ticket: %{assignment: assignment}} = handle) do
    cond do
      assignment["max_request_bytes"] > b.max_request_bytes or
        assignment["max_response_bytes"] > b.max_response_bytes or
          assignment["max_output_tokens"] > b.max_output_tokens ->
        {:error, :unsupported}

      remaining(handle) <= 0 ->
        {:error, :deadline}

      b.authorize.(assignment) != :ok ->
        {:error, :not_authorized}

      remaining(handle) <= 0 ->
        {:error, :deadline}

      true ->
        :ok
    end
  catch
    _, _ -> {:error, :not_authorized}
  end

  @doc false
  def remaining(handle),
    do: min(handle.deadline - mono(), handle.ticket.assignment["deadline_ms"] - now())

  defp now, do: System.system_time(:millisecond)
  defp mono, do: System.monotonic_time(:millisecond)
end
