defmodule IxwayWorker.Attachment.Plan do
  @moduledoc false

  alias IxwayWorker.Attachment.{Files, Recipe}

  @approvals [:owned_install, :licenses, :loopback_only, :storage, :runtime_launch, :model_load]
  @required ~w(stage directory helper helper_sha256 port identity owner_epoch inventory_sha256 check drained?)a
  @recipe Recipe.pins()

  def config(opts) do
    with true <- Keyword.keyword?(opts),
         true <- Enum.sort(Keyword.keys(opts)) == Enum.sort(@required),
         cfg = Map.new(opts),
         true <- is_function(cfg.check, 0) and is_function(cfg.drained?, 0),
         true <- cfg.port in 1025..65_535 and cfg.port != 11_434,
         true <- cfg.owner_epoch in 1..9_007_199_254_740_991,
         true <- Recipe.digest?(cfg.inventory_sha256) and Recipe.digest?(cfg.helper_sha256),
         true <- Recipe.template?(cfg.identity),
         {user, 0} <- System.cmd("/usr/bin/id", ["-u"]),
         {uid, ""} when uid > 0 <- Integer.parse(String.trim(user)),
         cfg = Map.put(cfg, :uid, uid),
         true <- Files.paths?(cfg) do
      {:ok, cfg}
    else
      _ -> {:error, :invalid_plan}
    end
  rescue
    _ -> {:error, :invalid_plan}
  end

  def describe(cfg) do
    plan = %{
      version: 1,
      permissions: :current_user_only,
      mode: :owned_only,
      approvals: @approvals,
      authority: :none,
      recipe: @recipe,
      endpoint: {{127, 0, 0, 1}, cfg.port},
      source: cfg.stage,
      directory: cfg.directory,
      files: ~w(runtime models home tmp),
      helper: cfg.helper,
      helper_sha256: cfg.helper_sha256,
      storage_bytes: Files.charged(),
      additional_free_bytes: Files.needed(),
      identity: cfg.identity,
      inventory_sha256: cfg.inventory_sha256,
      owner_epoch: cfg.owner_epoch
    }

    digest = plan |> :erlang.term_to_binary([:deterministic]) |> Recipe.sha()
    Map.put(plan, :sha256, digest)
  end

  def approved?(cfg, sha, approvals), do: approvals === @approvals and describe(cfg).sha256 == sha

  def guard(cfg, phase) do
    with false <- Node.alive?(),
         :nocookie <- Node.get_cookie(),
         {:ok,
          %{
            eligible: true,
            normal_pressure: true,
            inventory_sha256: inventory,
            observed_at_ms: wall,
            observed_mono_ms: mono,
            memory_limit_bytes: memory,
            storage_limit_bytes: storage,
            disk_free_bytes: disk
          }} <- cfg.check.(),
         true <- inventory == cfg.inventory_sha256,
         true <- is_integer(wall) and (System.system_time(:millisecond) - wall) in 0..15_000,
         true <- is_integer(mono) and (System.monotonic_time(:millisecond) - mono) in 0..15_000 do
      budget(phase, memory, storage, disk)
    else
      _ -> {:error, :ineligible}
    end
  rescue
    _ -> {:error, :ineligible}
  catch
    _, _ -> {:error, :ineligible}
  end

  defp budget({:loaded, size}, memory, _storage, _disk) when is_integer(size) and size > memory,
    do: {:error, :memory_limit}

  defp budget(phase, memory, storage, disk) do
    needed = if phase == :install, do: Files.needed(), else: 67_108_864

    cond do
      not is_integer(memory) or memory < @recipe.estimated_memory_bytes ->
        {:error, :memory_limit}

      not is_integer(storage) or min(storage, @recipe.max_storage_bytes) < Files.charged() ->
        {:error, :storage_limit}

      not is_integer(disk) or disk < needed ->
        {:error, :low_disk}

      true ->
        :ok
    end
  end

  def drained?(cfg) do
    cfg.drained?.() == true
  rescue
    _ -> false
  catch
    _, _ -> false
  end
end
