defmodule IxwayWorker.Transport.Exchange do
  @moduledoc false
  use GenServer

  alias IxwayWorker.Transport.Wire
  alias Tether.Stream

  @derive {Inspect, only: []}
  defstruct [:pid, :owner, :stream, :deadline]
  @opaque t :: %__MODULE__{}
  @failure {:error, :uncertain}
  @chunk 16_384

  @spec serve(
          stream :: struct(),
          assignment :: map(),
          deadline :: integer(),
          active :: (-> boolean()),
          callback :: (t() -> term())
        ) :: :ok
  def serve(stream, assignment, deadline, active, callback) do
    state = %{
      stream: stream,
      assignment: assignment,
      owner: self(),
      deadline: deadline,
      active: active,
      phase: :request,
      buffer: <<>>,
      read: 0,
      written: 0
    }

    if live?(state) do
      {:ok, pid} = GenServer.start(__MODULE__, state)
      exchange = %__MODULE__{pid: pid, owner: self(), stream: stream, deadline: deadline}

      try do
        callback.(exchange)
      after
        # A successful finish already terminated the exchange. An early
        # return must not be mistaken for a complete, empty response.
        if Process.alive?(pid), do: GenServer.cast(pid, :stop)
      end
    else
      Stream.reset(stream, "closed")
    end

    :ok
  end

  @spec call(exchange :: t(), request :: term()) :: term()
  def call(%__MODULE__{owner: owner} = exchange, request) when owner == self() do
    GenServer.call(exchange.pid, request, max(1, exchange.deadline - mono()))
  catch
    :exit, _ ->
      reset(exchange)
      @failure
  end

  def call(_, _), do: @failure

  @spec reset(exchange :: t()) :: :ok
  def reset(%__MODULE__{pid: pid, stream: stream}) do
    Stream.reset(stream, "closed")
    GenServer.cast(pid, :stop)
  end

  @impl true
  def init(state) do
    Process.monitor(state.owner)
    Process.send_after(self(), :expired, remaining(state))
    {:ok, state}
  end

  @impl true
  def handle_call(message, {pid, _}, %{owner: pid} = state) do
    if live?(state), do: advance(message, state), else: abort(state)
  end

  @impl true
  def handle_cast(:stop, state), do: expire(state)

  @impl true
  def handle_info({:DOWN, _, _, _, _}, state), do: expire(state)
  def handle_info(:expired, state), do: expire(state)

  @impl true
  def format_status(status), do: Map.new(status, fn {key, _} -> {key, :redacted} end)

  defp expire(state) do
    Stream.reset(state.stream, "closed")
    {:stop, :normal, state}
  end

  defp abort(state) do
    Stream.reset(state.stream, "closed")
    {:stop, :normal, @failure, state}
  end

  defp advance(:read, %{phase: :request, buffer: <<>>} = state) do
    case Stream.recv(state.stream, remaining(state)) do
      {:ok, bytes} when byte_size(bytes) in 1..65_536 ->
        total = state.read + byte_size(bytes)

        if total <= state.assignment["max_request_bytes"] and live?(state),
          do: read(%{state | buffer: bytes, read: total}),
          else: abort(state)

      :eof when state.read > 0 ->
        if live?(state), do: {:reply, :eof, %{state | phase: :status}}, else: abort(state)

      _ ->
        abort(state)
    end
  end

  defp advance(:read, %{phase: :request} = state), do: read(state)

  defp advance({:status, code, [{"content-type", content}]}, %{phase: :status} = state)
       when code in 200..599 and content in ["application/json", "text/event-stream"] do
    type = if content == "application/json", do: 1, else: 2
    send_frame(%{state | phase: :body}, 1, <<code::16, type>>)
  end

  defp advance({:write, bytes}, %{phase: :body} = state)
       when is_binary(bytes) and byte_size(bytes) in 1..@chunk do
    total = state.written + byte_size(bytes)

    if total <= state.assignment["max_response_bytes"],
      do: send_frame(%{state | written: total}, 2, bytes),
      else: abort(state)
  end

  defp advance({:finish, outcome}, %{phase: :body} = state) do
    with :ok <- Wire.check_receipt(:outcome, outcome, state.assignment),
         payload when byte_size(payload) <= 1024 <- IO.iodata_to_binary(:json.encode(outcome)),
         :ok <- frame(state, 3, payload),
         :ok <- Stream.close(state.stream) do
      {:stop, :normal, :ok, state}
    else
      _ -> abort(state)
    end
  end

  defp advance(_, state), do: abort(state)

  defp read(%{buffer: bytes} = state) do
    n = min(@chunk, byte_size(bytes))
    <<chunk::binary-size(^n), rest::binary>> = bytes
    {:reply, {:ok, chunk}, %{state | buffer: rest}}
  end

  defp send_frame(state, type, payload) do
    case frame(state, type, payload) do
      :ok -> {:reply, :ok, state}
      _ -> abort(state)
    end
  end

  defp frame(state, type, payload) do
    Stream.send(state.stream, <<type, byte_size(payload)::32, payload::binary>>, remaining(state))
  end

  defp live?(state), do: remaining(state) > 0 and state.active.()

  defp remaining(state),
    do:
      max(
        0,
        min(
          state.deadline - mono(),
          state.assignment["deadline_ms"] - System.system_time(:millisecond)
        )
      )

  defp mono, do: System.monotonic_time(:millisecond)
end
