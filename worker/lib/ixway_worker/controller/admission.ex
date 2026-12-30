defmodule IxwayWorker.Controller.Admission do
  @moduledoc false

  alias IxwayWorker.{Attachment, Bridge, Channel, Journal, Recovery, Transport}
  alias IxwayWorker.Attachment.Recipe

  @recipe Recipe.pins()
  @deny {:error, :not_authorized}
  @permanent [:revoked, :offline, :blocked]
  @reasons @permanent ++
             ~w(paused active asleep on_battery outside_schedule pressure thermal contention missing_signal draining)a

  # This latch is independent of both the controller mailbox and the network.
  # Invalidate an in-flight report before waiting for a drain or cancellation.
  def revision(worker), do: :atomics.get(worker.latch, 1)
  def retired?(worker), do: :atomics.get(worker.latch, 2) == 1

  def withdraw(worker, reason) when reason in @reasons do
    if reason in @permanent, do: :atomics.put(worker.latch, 2, 1)
    :atomics.add(worker.latch, 1, 1)

    case :ets.lookup(worker.table, :binding) do
      [{:binding, gate, _, _, _}] -> Recovery.withdraw(gate, reason)
      [] -> :ok
    end
  catch
    _, _ -> {:error, :unavailable}
  after
    if reason in @permanent, do: send(worker.pid, {:retire, reason})
  end

  def withdraw(_, _), do: {:error, :unsupported_reason}

  def allowed?(worker, consent?) do
    Process.alive?(worker.pid) and not retired?(worker) and not Node.alive?() and
      Node.get_cookie() == :nocookie and consent?.() === true
  catch
    _, _ -> false
  end

  def current(worker, cfg, id, epoch) do
    if allowed?(worker, cfg.consent?), do: cfg.current.(id, epoch), else: {:error, :revoked}
  catch
    _, _ -> {:error, :missing_signal}
  end

  def check_head(journal, cfg) do
    with {:ok, head} <- Journal.checkpoint(journal),
         {:ok, ^head} <- cfg.checkpoint.() do
      {:ok, head}
    else
      _ -> {:error, :checkpoint_mismatch}
    end
  catch
    _, _ -> {:error, :checkpoint_mismatch}
  end

  def authorize(worker, policy, assignment) do
    with [{:binding, _, guard, runtime, channel}] <- :ets.lookup(worker.table, :binding),
         [{:pair, link, rev}] <- :ets.lookup(worker.table, :pair),
         true <- valid?(worker, rev),
         :ok <- Recovery.authorize(guard, assignment),
         :ok <- policy.(assignment),
         :ok <- Attachment.authorize(runtime, assignment),
         {:ok, ^link} <- Channel.link(channel),
         :ok <- Recovery.authorize(guard, assignment),
         true <- valid?(worker, rev),
         [{:pair, ^link, ^rev}] <- :ets.lookup(worker.table, :pair) do
      :ok
    else
      _ -> @deny
    end
  catch
    _, _ -> @deny
  end

  def valid?(worker, rev), do: revision(worker) == rev and not retired?(worker)

  def resident?(runtime, %{"fence" => %{"runtime_boot_id" => boot}}) do
    match?({:ok, %{phase: :bound, runtime_boot_id: ^boot}}, Attachment.status(runtime))
  end

  # Run one local residency check only after the journal has granted the
  # slot. Never block the journal on a probe or probe for a duplicate or
  # occupied slot. The stream cannot transfer a request until we return.
  defp admit(worker, runtime, bridge, assignment) do
    rev = revision(worker)

    with {:ok, handle} <- Bridge.admit(bridge, assignment) do
      resident = resident?(runtime, assignment["identity"])

      if resident and Bridge.authorize(handle) == :ok and Bridge.pending(handle.ticket) == :ok and
           valid?(worker, rev) and Bridge.remaining(handle) > 0 do
        {:ok, handle}
      else
        case Journal.refuse(handle.ticket, :unavailable) do
          {:ok, %{"execution" => "refused_before_start"}} ->
            if not resident and valid?(worker, rev), do: withdraw(worker, :missing_signal)
            {:error, :unavailable}

          _ ->
            {:error, :uncertain}
        end
      end
    end
  end

  def callbacks(state, id, epoch, port) do
    %{worker: worker, runtime: runtime, journal: journal, cfg: cfg} = state
    authorize = &authorize(worker, cfg.authorize, &1)

    with {:ok, bridge} <-
           Bridge.for_device(
             journal: journal,
             identity: id,
             owner_epoch: epoch,
             engine_port: port,
             model: @recipe.model,
             max_request_bytes: @recipe.max_input_bytes,
             max_response_bytes: @recipe.max_response_bytes,
             max_output_tokens: @recipe.max_output_tokens,
             context_tokens: @recipe.context_tokens,
             authorize: authorize,
             verify_socket: fn assignment, socket ->
               with :ok <- Attachment.verify_socket(runtime, assignment, socket) do
                 authorize.(assignment)
               end
             end,
             confirm: cfg.confirm
           ) do
      {:ok,
       [
         admit: &admit(worker, runtime, bridge, &1),
         serve: &Bridge.serve/2,
         reconcile: &Bridge.reconcile(bridge, &1, &2)
       ]}
    end
  end

  # A restarted coordinator may have a disputed attempt but no runtime. Keep
  # reconciliation possible without implicitly starting a replacement owner.
  def status_only(journal) do
    [
      admit: fn _ -> @deny end,
      serve: fn _, exchange -> Transport.reset(exchange) end,
      reconcile: &Journal.reconcile(journal, &1, &2)
    ]
  end
end
