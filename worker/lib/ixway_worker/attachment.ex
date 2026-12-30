defmodule IxwayWorker.Attachment do
  @moduledoc """
  Experimental, opt-in owner of one pinned Apple Silicon runtime.

  Inspect existing services without changing them. Only a fresh instance
  started by the packaged launcher can serve. The local coordinator supplies
  the verified startup paths, helper digest, immutable deployment template,
  inventory review, policy checks and an independent custody barrier. No
  option or action here is accepted from a gateway message.

  Preview the full plan, collect explicit local consent, apply once and then
  request the approved load. Bind the reviewed identity to the returned boot
  only after independent measurement and authorization. In the bridge,
  recheck authorize/2 and verify_socket/3 immediately before writing. A
  missing observation always withholds the handoff. Keep physical holds in
  the independent journal across all errors and process lifetimes.
  """
  use GenServer, restart: :temporary
  alias IxwayWorker.Attachment.{Files, Native, Plan, Probe, Recipe}

  # A positive refresh shares the serial owner with local handoff checks.
  # A slow inventory read must not consume the whole authorization budget.
  @refresh_ms 400

  @type failure :: {:error, atom()}
  @type owner :: GenServer.server()

  @doc "Inspect only the existing default Ollama loopback endpoint. Never grant traffic."
  @spec inspect_existing() :: map()
  defdelegate inspect_existing(), to: Probe, as: :inspect_default

  @doc "Check staged inputs and current capacity. No launch, service change or download."
  @spec preview(keyword()) :: {:ok, map()} | failure()
  def preview(options) do
    with {:ok, cfg} <- Plan.config(options),
         :ok <- Plan.guard(cfg, :install),
         :ok <- Files.verify_stage(cfg),
         :ok <- Plan.guard(cfg, :install) do
      {:ok, Plan.describe(cfg)}
    end
  end

  @doc "Start the owner closed. A pre-existing workspace requires fenced recovery."
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "Apply this exact digest with all separate approval decisions. Never auto-load."
  @spec apply_plan(owner(), String.t(), [atom()]) :: {:ok, map()} | failure()
  def apply_plan(owner, digest, approvals), do: call(owner, {:apply, digest, approvals}, 60_000)

  @doc "Explicitly pre-load only the approved local model, without any prompt."
  @spec load(owner(), String.t()) :: {:ok, map()} | failure()
  def load(owner, digest), do: call(owner, {:load, digest}, 30_000)

  @doc "Check observed boot and reviewed evidence against the immutable deployment."
  @spec bind(owner(), map()) :: :ok | failure()
  def bind(owner, identity), do: call(owner, {:bind, identity})

  @doc "Validate local assignment bounds and current eligibility. Additional authority is required."
  @spec authorize(owner(), map()) :: :ok | failure()
  def authorize(owner, assignment), do: call(owner, {:authorize, assignment}, 900)

  @doc "Check the exact established socket on the current child before any request byte."
  @spec verify_socket(owner(), map(), :gen_tcp.socket()) :: :ok | failure()
  def verify_socket(owner, assignment, socket),
    do: call(owner, {:verify, assignment, socket}, 3000)

  @doc """
  Check one diagnostic connection to an unbound, loaded child and close
  serving admission permanently for that boot. Sends no data. The trusted
  local caller must obtain independent consent and record durable custody
  before any possible submission. This is never a serving authorization,
  evidence of completion or permission to reuse the slot.
  """
  @spec seal_diagnostic(owner(), String.t(), String.t(), :gen_tcp.socket()) :: :ok | failure()
  def seal_diagnostic(owner, digest, boot, socket),
    do: call(owner, {:seal_diagnostic, digest, boot, socket}, 3000)

  @doc "Check the child and, for a bound deployment, its exact current residency."
  @spec status(owner()) :: {:ok, map()} | failure()
  def status(owner), do: call(owner, :status)

  @doc "Rehash the owned input files and check the current process and residency."
  @spec doctor(owner()) :: {:ok, map()} | failure()
  def doctor(owner), do: call(owner, :doctor, 15_000)

  @doc "Close admission, then request shutdown only when independently drained."
  @spec disconnect(owner()) :: :ok | failure()
  def disconnect(owner), do: call(owner, :disconnect, 6000)

  @doc "With prior processes independently fenced, permit removal of an interrupted install."
  @spec recover(owner(), String.t(), (String.t() -> :ok | failure())) :: :ok | failure()
  def recover(owner, digest, confirm), do: call(owner, {:recover, digest, confirm})

  @doc "Remove recognized owned files after explicit deletion approval, retaining staged originals."
  @spec uninstall(owner(), String.t(), :remove_owned) :: :ok | failure()
  def uninstall(owner, digest, :remove_owned), do: call(owner, {:remove, digest}, 15_000)

  defp call(owner, action, timeout \\ 3000) do
    GenServer.call(owner, action, timeout)
  catch
    :exit, _ -> {:error, :state_unknown}
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    with {:ok, cfg} <- Plan.config(opts) do
      phase =
        if File.lstat(cfg.directory) == {:error, :enoent}, do: :new, else: :recovery_required

      {:ok,
       %{
         cfg: cfg,
         sha: Plan.describe(cfg).sha256,
         phase: phase,
         child: nil,
         boot: nil,
         identity: nil,
         size: nil
       }}
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call({:apply, sha, approvals}, _, s) do
    cond do
      not Plan.approved?(s.cfg, sha, approvals) -> deny(s, :consent_required)
      s.phase in [:started, :loaded, :bound] -> diagnostic(s)
      s.phase == :new -> install(s)
      true -> deny(s, :recovery_required)
    end
  end

  def handle_call({:load, sha}, _, %{sha: sha, phase: :started} = s) do
    with true <- Plan.drained?(s.cfg),
         :ok <- Files.verify_owned(s.cfg, s.sha),
         :ok <- eligible(s),
         {:ok, size} <- Probe.load(s.cfg.port, check(s)),
         :ok <- Plan.guard(s.cfg, {:loaded, size}) do
      report(%{s | phase: :loaded, size: size})
    else
      _ -> deny(withhold(s), :load_unconfirmed)
    end
  end

  def handle_call({:load, sha}, _, %{sha: sha, phase: phase} = s) when phase in [:loaded, :bound],
    do: diagnostic(s)

  def handle_call({:bind, id}, _, %{phase: phase} = s) when phase in [:loaded, :bound] do
    with true <- is_nil(s.identity) or s.identity === id,
         true <- Recipe.matches?(s.cfg, s.boot, id),
         :ok <- eligible(s),
         {:ok, _} <- resident(s) do
      {:reply, :ok, %{s | phase: :bound, identity: id}}
    else
      _ -> deny(s, :binding_refused)
    end
  end

  def handle_call({:authorize, a}, _, s), do: {:reply, allow(s, a), s}

  def handle_call({:verify, a, socket}, _, s) do
    with :ok <- allow(s, a),
         {:ok, _} <- resident(s),
         :ok <- allow(s, a),
         {:ok, remote} <- Probe.socket(s.cfg.port, socket),
         :ok <- Native.socket(s.child, remote),
         true <- Recipe.valid?(s.identity, s.cfg.owner_epoch, a) do
      {:reply, :ok, s}
    else
      _ -> deny(s, :handoff_refused)
    end
  end

  def handle_call(
        {:seal_diagnostic, sha, boot, socket},
        _,
        %{phase: :loaded, sha: sha, boot: boot, identity: nil} = s
      )
      when is_binary(boot) do
    closed = withhold(s)

    with true <- Plan.drained?(s.cfg),
         :ok <- eligible(s),
         {:ok, _} <- resident(s),
         :ok <- eligible(s),
         {:ok, peer} <- Probe.socket(s.cfg.port, socket),
         :ok <- Native.socket(s.child, peer) do
      {:reply, :ok, closed}
    else
      _ -> deny(closed, :diagnostic_refused)
    end
  end

  def handle_call(:status, _, s) do
    cond do
      s.phase in [:started, :loaded, :bound] and not Native.current?(s.child) ->
        report(withhold(s))

      s.phase == :bound and not match?({:ok, _}, resident(s, @refresh_ms)) ->
        deny(s, :unverified_residency)

      true ->
        report(s)
    end
  end

  def handle_call(:doctor, _, s), do: diagnostic(s)

  def handle_call(:disconnect, _, %{phase: phase} = s) when phase in [:new, :stopped, :removed],
    do: {:reply, :ok, s}

  def handle_call(:disconnect, _, %{phase: :recovery_required} = s), do: deny(s, :fence_required)

  def handle_call(:disconnect, _, s) do
    closed = withhold(s)

    cond do
      not Plan.drained?(s.cfg) ->
        deny(closed, :custody_unresolved)

      is_port(s.child) and Native.stop(s.child) ->
        {:reply, :ok, %{closed | phase: :stopped, child: nil, boot: nil, size: nil}}

      true ->
        deny(%{closed | phase: :recovery_required}, :state_unknown)
    end
  end

  def handle_call({:recover, sha, confirm}, _, %{sha: sha, phase: :recovery_required} = s) do
    with true <- is_nil(s.child) or is_nil(Port.info(s.child)),
         true <- Files.marker?(s.cfg, sha) and Plan.drained?(s.cfg),
         true <- confirmed?(confirm, sha),
         true <- Probe.vacant?(s.cfg.port, :fenced_cleanup) do
      {:reply, :ok, %{s | phase: :stopped, child: nil, boot: nil, size: nil, identity: nil}}
    else
      _ -> deny(s, :fence_required)
    end
  end

  def handle_call({:remove, sha}, _, %{phase: :stopped, sha: sha} = s) do
    with true <- Plan.drained?(s.cfg),
         :ok <- Files.remove(s.cfg, sha) do
      {:reply, :ok, %{s | phase: :removed}}
    else
      _ -> deny(s, :preserved)
    end
  end

  def handle_call({:remove, sha}, _, %{phase: :removed, sha: sha} = s), do: {:reply, :ok, s}
  def handle_call(_, _, s), do: deny(s, :invalid_state)

  @impl true
  def handle_info({p, {:exit_status, _}}, %{child: p} = s), do: {:noreply, lost(s)}
  def handle_info({:EXIT, p, _}, %{child: p} = s), do: {:noreply, lost(s)}
  def handle_info(_, s), do: {:noreply, s}

  @impl true
  def terminate(_, s), do: Native.close(s.child)

  @impl true
  def format_status(status), do: Map.new(status, fn {k, _} -> {k, :redacted} end)

  defp install(%{cfg: cfg} = s) do
    with true <- Plan.drained?(cfg),
         :ok <- Plan.guard(cfg, :install),
         :ok <- Files.verify_stage(cfg),
         true <- Probe.vacant?(cfg.port),
         :ok <- Plan.guard(cfg, :install),
         :ok <- Files.reserve(cfg, s.sha) do
      launch(s)
    else
      {:error, r} -> deny(s, r)
      _ -> deny(s, :unavailable)
    end
  end

  defp launch(%{cfg: cfg} = s) do
    with :ok <- Files.prepare(cfg, s.sha),
         :ok <- Plan.guard(cfg, :start),
         true <- Probe.vacant?(cfg.port) and Plan.drained?(cfg),
         {:ok, p, boot} <- Native.start(cfg) do
      started = %{s | phase: :started, child: p, boot: boot}

      if Probe.empty(cfg.port, check(started)) == :ok,
        do: report(started),
        else: deny(withhold(started), :unverified_runtime)
    else
      _ -> deny(lost(s), :installation_incomplete)
    end
  end

  defp diagnostic(s) do
    with true <- s.phase in [:started, :loaded, :bound],
         :ok <- Files.verify_owned(s.cfg, s.sha),
         :ok <- eligible(s),
         :ok <- checked(s) do
      report(s)
    else
      _ -> deny(if(is_port(s.child), do: withhold(s), else: s), :verification_failed)
    end
  end

  defp checked(%{phase: :started} = s), do: Probe.empty(s.cfg.port, check(s))
  defp checked(s), do: if(match?({:ok, _}, resident(s)), do: :ok, else: :error)

  defp resident(%{size: size} = s, timeout \\ 1500) do
    with {:ok, ^size} <- Probe.resident(s.cfg.port, check(s), timeout),
         :ok <- Plan.guard(s.cfg, {:loaded, size}) do
      {:ok, size}
    else
      _ -> {:error, :unverified_residency}
    end
  end

  defp check(s) do
    fn peer ->
      with :ok <- Plan.guard(s.cfg, {:loaded, s.size}) do
        Native.socket(s.child, peer)
      end
    end
  end

  defp eligible(s) do
    with :ok <- Plan.guard(s.cfg, {:loaded, s.size}),
         true <- Native.current?(s.child) do
      :ok
    else
      _ -> {:error, :ineligible}
    end
  end

  defp allow(%{phase: :bound} = s, a) do
    if Recipe.valid?(s.identity, s.cfg.owner_epoch, a),
      do: eligible(s),
      else: {:error, :assignment_refused}
  end

  defp allow(_, _), do: {:error, :not_bound}

  defp confirmed?(verify, sha) do
    verify.(sha) == :ok
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp withhold(s), do: %{s | phase: :withheld, identity: nil}
  defp lost(s), do: %{s | phase: :recovery_required, child: nil, identity: nil}
  defp deny(s, reason), do: {:reply, {:error, reason}, s}

  defp report(s) do
    status = %{
      phase: s.phase,
      sha256: s.sha,
      engine_port: s.cfg.port,
      runtime_boot_id: s.boot,
      resident_bytes: s.size,
      authority: :none,
      model: Recipe.pins().model
    }

    {:reply, {:ok, status}, s}
  end
end
