defmodule IxwayWorker.Journal.Store do
  @moduledoc false

  import Bitwise

  alias IxwayWorker.Journal.Ledger

  @head "attempts.v1"
  @temporary "uncommitted"
  @owner "exclusive"
  @limit 4_194_304

  # Never bootstrap on start. In particular a missing snapshot after power
  # loss must not be interpreted as an empty worker.
  def initialize(directory) do
    with :ok <- path(directory),
         :ok <- private_dir(Path.dirname(directory)),
         :ok <- File.mkdir(directory),
         :ok <- File.chmod(directory, 0o700),
         :ok <- sync_dir(Path.dirname(directory)),
         {:ok, store} <- acquire(directory) do
      try do
        case save(store, Ledger.empty(), :initialize) do
          {:ok, _store} -> :ok
          _ -> {:error, :storage_unavailable}
        end
      after
        release(store)
      end
    else
      {:error, :eexist} -> {:error, :already_initialized}
      _ -> {:error, :storage_unavailable}
    end
  end

  def open(directory, observe, publish) do
    with :ok <- path(directory),
         {:ok, store} <- acquire(directory) do
      case load(directory) do
        {:ok, checkpoint, ledger} ->
          {:ok, %{store | checkpoint: checkpoint, observe: observe, publish: publish}, ledger}

        _ ->
          release(store)
          {:error, :recovery_required}
      end
    end
  end

  def release(%{keeper: pid, monitor: monitor}) do
    send(pid, {:release, self()})

    receive do
      {:DOWN, ^monitor, :process, ^pid, _reason} -> :ok
    after
      1_000 -> :ok
    end
  end

  def current?(store) do
    with :ok <- private_dir(store.directory),
         :ok <- owned(store.directory, file(store.directory, @owner)),
         true <- File.read(file(store.directory, @owner)) == {:ok, store.token},
         {:ok, hash, _bytes} <- frame(store.directory) do
      Base.encode16(hash, case: :lower) == store.checkpoint.sha256
    else
      _ -> false
    end
  end

  # The sole writer owns an exclusive marker even across independent VMs.
  # A keeper releases it on local owner death. Machine/VM loss leaves it in
  # place until an offline custodian proves the old worker fenced.
  defp acquire(directory) do
    with :ok <- private_dir(directory) do
      token = :crypto.strong_rand_bytes(32)
      owner = self()
      {keeper, monitor} = spawn_monitor(fn -> keep(owner, directory, token) end)

      receive do
        {:acquired, ^keeper} ->
          {:ok,
           %{
             directory: directory,
             token: token,
             checkpoint: nil,
             keeper: keeper,
             monitor: monitor,
             observe: fn _, _ -> :ok end,
             publish: fn _ -> :ok end
           }}

        {:DOWN, ^monitor, :process, ^keeper, _reason} ->
          {:error, :writer_unavailable}
      end
    end
  end

  defp keep(owner, directory, token) do
    ref = Process.monitor(owner)
    path = file(directory, @owner)

    with :ok <- exclusive(path, token, fn _ -> :ok end),
         :ok <- owned(directory, path),
         :ok <- sync_dir(directory) do
      send(owner, {:acquired, self()})

      receive do
        {:release, ^owner} -> :ok
        {:DOWN, ^ref, :process, ^owner, _reason} -> :ok
      end

      if File.read(path) == {:ok, token}, do: File.rm(path)
    end
  end

  def inspect_head(directory) do
    with :ok <- path(directory),
         :ok <- private_dir(directory),
         {:ok, checkpoint, _ledger} <- load(directory) do
      {:ok, checkpoint}
    else
      _ -> {:error, :recovery_required}
    end
  end

  # Use only in exclusive offline recovery. Confirm the same head and
  # marker both before and after the trusted external fencing decision.
  def unlock(directory, checkpoint, confirm) do
    with {:ok, ^checkpoint} <- inspect_head(directory),
         path = file(directory, @owner),
         :ok <- owned(directory, path),
         {:ok, token} when byte_size(token) == 32 <- File.read(path),
         :ok <- confirm.(checkpoint),
         {:ok, ^checkpoint} <- inspect_head(directory),
         {:ok, ^token} <- File.read(path),
         :ok <- File.rm(path),
         :ok <- sync_dir(directory) do
      :ok
    else
      _ -> {:error, :recovery_required}
    end
  end

  def save(store, ledger, event) do
    directory = store.directory
    head = file(directory, @head)
    next = file(directory, @temporary)
    bytes = IO.iodata_to_binary(:json.encode(ledger))
    hash = :crypto.hash(:sha256, bytes)
    checkpoint = checkpoint(ledger, hash)
    observe = fn stage -> store.observe.(event, stage) end

    with true <- byte_size(bytes) < @limit - 36,
         :ok <- observe.(:before_write),
         :ok <- remove_unpublished(directory, next),
         :ok <- exclusive(next, <<"IXJ", 1, hash::binary, bytes::binary>>, observe),
         true <- previous?(store),
         :ok <- File.rename(next, head),
         :ok <- observe.(:after_rename),
         :ok <- sync_dir(directory),
         :ok <- observe.(:after_directory_sync),
         :ok <- store.publish.(checkpoint),
         :ok <- observe.(:after_publish) do
      {:ok, %{store | checkpoint: checkpoint}}
    else
      _ -> {:error, :recovery_required}
    end
  rescue
    _ -> {:error, :recovery_required}
  catch
    _, _ -> {:error, :recovery_required}
  end

  defp previous?(%{checkpoint: nil, directory: directory}),
    do: File.lstat(file(directory, @head)) == {:error, :enoent}

  defp previous?(store), do: current?(store)

  # The old head remains authoritative until rename. No acknowledgement or
  # engine launch can occur from a staging file, even when it was synced.
  defp remove_unpublished(directory, path) do
    case File.lstat(path) do
      {:error, :enoent} -> :ok
      _ -> with :ok <- owned(directory, path), do: File.rm(path)
    end
  end

  defp exclusive(path, bytes, observe) do
    with {:ok, fd} <- :file.open(path, [:raw, :binary, :write, :exclusive]) do
      try do
        with :ok <- File.chmod(path, 0o600),
             :ok <- :file.write(fd, bytes),
             :ok <- observe.(:after_write),
             :ok <- :file.sync(fd) do
          observe.(:after_file_sync)
        end
      after
        :file.close(fd)
      end
    end
  end

  defp sync_dir(directory) do
    with {:ok, fd} <- :file.open(directory, [:raw, :read, :directory]) do
      try do
        :file.sync(fd)
      after
        :file.close(fd)
      end
    end
  end

  defp frame(directory) do
    path = file(directory, @head)

    with :ok <- owned(directory, path),
         {:ok, <<"IXJ", 1, hash::binary-size(32), bytes::binary>>}
         when byte_size(bytes) < @limit - 36 <- File.read(path),
         true <- :crypto.hash(:sha256, bytes) == hash do
      {:ok, hash, bytes}
    else
      _ -> {:error, :recovery_required}
    end
  end

  defp load(directory) do
    with {:ok, hash, bytes} <- frame(directory),
         ledger <- :json.decode(bytes),
         true <- Ledger.valid?(ledger) do
      {:ok, checkpoint(ledger, hash), ledger}
    else
      _ -> {:error, :recovery_required}
    end
  rescue
    _ -> {:error, :recovery_required}
  end

  defp checkpoint(ledger, hash),
    do: %{sequence: ledger["sequence"], sha256: Base.encode16(hash, case: :lower)}

  defp path(directory) do
    if is_binary(directory) and String.valid?(directory) and
         not String.contains?(directory, <<0>>) and
         Path.type(directory) == :absolute and Path.expand(directory) == directory and
         directory != "/" do
      :ok
    else
      {:error, :unsafe_path}
    end
  end

  defp private_dir(directory) do
    case File.lstat(directory) do
      {:ok, %{type: :directory, mode: mode}} when band(mode, 0o777) == 0o700 -> :ok
      _ -> {:error, :unsafe_path}
    end
  end

  defp owned(directory, path) do
    with {:ok, %{uid: uid}} <- File.lstat(directory),
         {:ok, %{type: :regular, links: 1, uid: ^uid, mode: mode, size: size}} <- File.lstat(path),
         true <- band(mode, 0o777) == 0o600 and size <= @limit do
      :ok
    else
      _ -> {:error, :unsafe_path}
    end
  end

  defp file(directory, name), do: Path.join(directory, name)
end
