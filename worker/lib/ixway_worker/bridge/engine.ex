defmodule IxwayWorker.Bridge.Engine do
  @moduledoc false

  alias IxwayWorker.{Bridge, Journal}
  alias IxwayWorker.Bridge.{HTTP, Native, Pipe}

  # The journal grants this temporary process a possible handoff before
  # we touch the socket. Every subsequent error is conservatively held.
  def run(handle, active, owner, ref, bytes, stream) do
    pipe = Pipe.watch(handle, owner, ref)
    b = handle.bridge
    assignment = handle.ticket.assignment
    emit = &deliver(pipe, active, &1, &2)

    hooks = %{
      check: fn -> Pipe.check(pipe) end,
      authorize: fn socket ->
        :ok = Bridge.authorize(handle)
        b.verify_socket.(assignment, socket)
      end,
      head: &begin_response(pipe, active, &1, &2, b.model),
      data: &receive_bytes(&1, &2, emit)
    }

    response = HTTP.post(b.engine_port, bytes, stream, assignment["max_response_bytes"], hooks)
    finish_response(pipe, response, b.model, emit)
    {:ok, _} = Journal.event(active, :complete)
    Pipe.check(pipe)
    facts = %{status: response.status, stream: stream}

    result =
      if response.status < 300 and confirmed?(b, assignment, facts) do
        Pipe.check(pipe)
        Journal.finish(active, :completed)
      else
        Journal.event(active, :uncertain)
      end

    {:ok, outcome} = result
    Pipe.deliver(pipe, {:finish, outcome})
  catch
    :throw, :disconnected -> Journal.event(active, :disconnected)
    _, _ -> Journal.event(active, :uncertain)
  end

  defp confirmed?(bridge, assignment, facts) do
    bridge.confirm.(assignment, facts) == :completed
  catch
    _, _ -> false
  end

  defp begin_response(pipe, active, code, type, model) do
    {:ok, _} = Journal.event(active, :accepted)

    if type == "text/event-stream" do
      Pipe.deliver(pipe, {:status, code, type})
      %{status: code, sse: Native.stream(model)}
    else
      %{status: code, parts: [], batch: [], count: 0}
    end
  end

  defp receive_bytes(%{sse: sse} = response, bytes, emit),
    do: %{response | sse: Native.feed(sse, bytes, emit)}

  # Compact tiny reads in bounded batches. One-byte packets cannot retain
  # a linked list of one heap object per byte for the full response.
  defp receive_bytes(%{count: 255} = response, bytes, _) do
    block = join([bytes | response.batch])
    %{response | parts: [block | response.parts], batch: [], count: 0}
  end

  defp receive_bytes(response, bytes, _),
    do: %{response | batch: [bytes | response.batch], count: response.count + 1}

  defp join(parts), do: parts |> Enum.reverse() |> IO.iodata_to_binary()

  defp finish_response(_, %{sse: sse}, _, emit), do: Native.finish(sse, emit)

  defp finish_response(pipe, %{parts: parts, batch: batch, status: status}, model, emit) do
    body = join([join(batch) | parts])
    :ok = Native.response(body, status, model)
    Pipe.deliver(pipe, {:status, status, "application/json"})
    emit.(body, false)
  end

  defp deliver(pipe, active, bytes, sent) do
    n = min(16_384, byte_size(bytes))
    <<part::binary-size(^n), rest::binary>> = bytes
    :ok = Pipe.deliver(pipe, {:data, part})
    unless sent, do: {:ok, _} = Journal.event(active, :partial)
    if rest != "", do: deliver(pipe, active, rest, true), else: :ok
  end
end
