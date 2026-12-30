defmodule IxwayWorker.Bridge.Workload do
  @moduledoc false

  # Native has already checked the complete key set, types, stream options,
  # role order, zero temperature and assignment bounds. Restrict the decoded
  # input here before any engine launch. Do not rewrite the forwarded bytes.
  @pin IxwayWorker.Attachment.Recipe.pins()
  @pairs [{2, 3}, {5, 7}, {0, 6}, {8, 8}, {4, 3}, {6, 7}, {2, 2}, {9, 5}, {3, 0}, {7, 4}]
  @tasks for {a, b} <- @pairs, do: "What is #{a} + #{b}? Reply with only the decimal integer."

  def accepts?(:native, _, _), do: true

  def accepts?(
        :synthetic_chat,
        %{
          "model" => model,
          "max_tokens" => cap,
          "messages" => [%{"role" => "user", "content" => task}]
        },
        size
      ) do
    @pin.workload == "synthetic_chat" and model == @pin.model and
      size in 1..@pin.max_input_bytes and cap in 1..@pin.max_output_tokens and
      task in @tasks
  end

  def accepts?(_, _, _), do: false
end
