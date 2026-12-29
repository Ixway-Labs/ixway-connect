defmodule IxwayWorker.Attachment.Files do
  @moduledoc false
  import Bitwise
  alias IxwayWorker.Attachment.Recipe

  @marker ".ixway-owned-v1"
  # Ollama consults both stores even for an inventory read. Create the
  # empty v2 store here so the runtime never needs write access to either.
  @dirs ~w(runtime home tmp models models/blobs models/manifests-v2 models/manifests models/manifests/registry.ollama.ai models/manifests/registry.ollama.ai/library models/manifests/registry.ollama.ai/library/qwen2.5)
  @home %{
    "home/.ollama" => :directory,
    "home/.ollama/id_ed25519" => :private_file,
    "home/.ollama/id_ed25519.pub" => :private_file,
    "home/.ollama/config.json" => :private_file
  }
  @scratch 67_108_864
  @recipe Recipe.pins()
  @installed @recipe.installed_bytes + @recipe.model_storage_bytes
  @workspace @installed + @recipe.runtime_archive_bytes + @scratch
  @staged @recipe.runtime_archive_bytes + @recipe.model_storage_bytes
  @max_helper 67_108_864

  def needed, do: @workspace
  def charged, do: @staged + @workspace

  def paths?(cfg) do
    roots = [cfg.directory, cfg.stage, cfg.helper]

    Enum.all?(roots, &path?/1) and Path.basename(cfg.helper) == "ixway-connect-attachment" and
      Enum.all?(roots, fn root ->
        Enum.all?(roots -- [root], fn other -> not String.starts_with?(root, other <> "/") end)
      end) and length(Enum.uniq(roots)) == 3 and
      private?(Path.dirname(cfg.directory), cfg.uid) and
      safe_parents?(Path.dirname(cfg.helper)) and safe_parents?(cfg.stage)
  end

  defp path?(p),
    do:
      is_binary(p) and byte_size(p) in 2..900 and String.valid?(p) and
        not String.contains?(p, [<<0>>, "\n", "\r"]) and Path.type(p) == :absolute and
        Path.expand(p) == p

  defp safe_parents?(p) do
    p
    |> Path.split()
    |> Enum.scan(&Path.join(&2, &1))
    |> Enum.all?(&match?({:ok, %{type: :directory}}, File.lstat(&1)))
  end

  defp private?(p, uid) do
    safe_parents?(p) and
      match?({:ok, %{uid: ^uid, mode: mode}} when band(mode, 0o777) == 0o700, File.lstat(p))
  end

  def verify_stage(cfg) do
    with true <- paths?(cfg),
         :ok <- helper(cfg),
         :ok <- verify_files(cfg.stage, Recipe.files()) do
      :ok
    else
      _ -> {:error, :unverified_source}
    end
  end

  def helper(cfg) do
    with {:ok, %{type: :regular, size: size, mode: mode}}
         when size in 1..@max_helper and band(mode, 0o111) != 0 <- File.lstat(cfg.helper),
         :ok <- verify(cfg.helper, size, cfg.helper_sha256) do
      :ok
    else
      _ -> {:error, :unverified_helper}
    end
  end

  defp verify_files(root, files) do
    Enum.reduce_while(files, :ok, fn {name, size, expected}, _ ->
      case verify(Path.join(root, name), size, expected) do
        :ok -> {:cont, :ok}
        error -> {:halt, error}
      end
    end)
  end

  def verify(path, size, expected) do
    with true <- safe_parents?(Path.dirname(path)),
         {:ok, %{type: :regular, size: ^size, links: 1, mode: mode} = before}
         when band(mode, 0o022) == 0 <- File.lstat(path, time: :posix),
         ^expected <- digest(path),
         {:ok, after_read} <- File.lstat(path, time: :posix),
         true <- Map.delete(before, :atime) == Map.delete(after_read, :atime) do
      :ok
    else
      _ -> {:error, :unverified_file}
    end
  rescue
    _ -> {:error, :unverified_file}
  end

  def digest(path) do
    File.stream!(path, 1_048_576, [:read, :binary])
    |> Enum.reduce(:crypto.hash_init(:sha256), &:crypto.hash_update(&2, &1))
    |> :crypto.hash_final()
    |> Recipe.hex()
  end

  def marker?(cfg, sha) do
    path = Path.join(cfg.directory, @marker)

    with true <- private?(cfg.directory, cfg.uid),
         {:ok, %{type: :regular, links: 1, uid: uid, mode: mode, size: 64}} <- File.lstat(path),
         true <- uid == cfg.uid and band(mode, 0o777) == 0o600 do
      File.read(path) == {:ok, sha}
    else
      _ -> false
    end
  end

  # mkdir is the exclusion point across processes and independent BEAMs.
  # An interrupted ownership write is never adopted as a new install.
  def reserve(cfg, sha) do
    with true <- private?(Path.dirname(cfg.directory), cfg.uid),
         :ok <- File.mkdir(cfg.directory),
         :ok <- File.chmod(cfg.directory, 0o700),
         path = Path.join(cfg.directory, @marker),
         {:ok, :ok} <-
           File.open(path, [:write, :exclusive, :binary], fn file ->
             with :ok <- File.chmod(path, 0o600),
                  :ok <- IO.binwrite(file, sha),
                  do: :file.sync(file)
           end),
         true <- marker?(cfg, sha) do
      :ok
    else
      _ -> {:error, :ownership_required}
    end
  end

  def prepare(cfg, sha) do
    dir = cfg.directory
    archive = Path.join(dir, "runtime.tgz")
    bin = Path.join(dir, "runtime")
    # The verified Darwin archive contains binary extended attributes that
    # OTP rejects in PAX records. Use the built-in reader with exact members,
    # an empty environment, no recursion and no extended metadata.
    with true <- marker?(cfg, sha),
         {:unix, :darwin} <- :os.type(),
         :ok <- make_dirs(dir),
         :ok <- copy_inputs(cfg),
         :ok <- verify(archive, @recipe.runtime_archive_bytes, @recipe.runtime_archive_sha256),
         :ok <- unpack_darwin(archive, bin),
         :ok <- File.rm(archive),
         :ok <- verify_owned(cfg, sha) do
      :ok
    else
      _ -> {:error, :installation_incomplete}
    end
  rescue
    _ -> {:error, :installation_incomplete}
  end

  defp unpack_darwin(archive, bin) do
    options =
      ~w(-i COPYFILE_DISABLE=1 PATH=/usr/bin:/bin /usr/bin/tar --no-mac-metadata --no-xattrs --no-acls --no-fflags --no-same-owner --no-recursion -xzf)

    args = options ++ [archive, "-C", bin, "--"] ++ Map.keys(Recipe.runtime())

    case System.cmd("/usr/bin/env", args, stderr_to_stdout: true) do
      {"", 0} -> :ok
      _ -> :error
    end
  end

  # Include every regular payload, including auxiliary executables, dynamic
  # libraries and Metal programs. The inventory separately checks link targets.
  def runtime_digest(bin) do
    Recipe.runtime()
    |> Enum.filter(fn {_, size} -> is_integer(size) end)
    |> Enum.sort()
    |> Enum.map(fn {name, _} -> [digest(Path.join(bin, name)), "  ", name, "\n"] end)
    |> Recipe.sha()
  end

  defp make_dirs(dir) do
    Enum.reduce_while(@dirs, :ok, fn name, _ ->
      path = Path.join(dir, name)

      with :ok <- File.mkdir(path),
           :ok <- File.chmod(path, 0o700) do
        {:cont, :ok}
      else
        _ -> {:halt, :error}
      end
    end)
  end

  defp copy_inputs(cfg) do
    Enum.reduce_while(Recipe.files(), :ok, fn {name, size, _}, _ ->
      dest = if name == "downloads/runtime.tgz", do: "runtime.tgz", else: name
      out = Path.join(cfg.directory, dest)

      with {:ok, {:ok, ^size}} <-
             File.open(out, [:write, :exclusive, :binary], fn f ->
               File.copy(Path.join(cfg.stage, name), f, size)
             end),
           :ok <- File.chmod(out, 0o400) do
        {:cont, :ok}
      else
        _ -> {:halt, :error}
      end
    end)
  end

  def verify_owned(cfg, sha) do
    with true <- marker?(cfg, sha),
         {:ok, paths} <- inventory(cfg),
         false <- Map.has_key?(paths, "runtime.tgz"),
         true <- Enum.all?(layout(), fn {name, spec} -> Map.get(paths, name) == spec end),
         :ok <- verify_files(cfg.directory, tl(Recipe.files())),
         true <-
           runtime_digest(Path.join(cfg.directory, "runtime")) == @recipe.runtime_tree_sha256,
         size = Map.fetch!(Recipe.runtime(), "ollama"),
         :ok <-
           verify(
             Path.join(cfg.directory, "runtime/ollama"),
             size,
             @recipe.runtime_executable_sha256
           ) do
      :ok
    else
      _ -> {:error, :drift}
    end
  rescue
    File.Error -> {:error, :drift}
  end

  defp layout do
    runtime = Map.new(Recipe.runtime(), fn {name, spec} -> {"runtime/" <> name, spec} end)
    models = Map.new(tl(Recipe.files()), fn {name, size, _} -> {name, size} end)
    Map.new(@dirs, &{&1, :directory}) |> Map.merge(runtime) |> Map.merge(models)
  end

  # Cleanup inspects every name and never follows a link. Unknown material
  # is preserved for the owner, including unexpected runtime-created files.
  defp inventory(cfg) do
    allowed =
      layout()
      |> Map.merge(@home)
      |> Map.merge(%{@marker => 64, "runtime.tgz" => @recipe.runtime_archive_bytes})

    walk(cfg, allowed, "", %{})
  end

  defp walk(cfg, allowed, parent, found) do
    root = Path.join(cfg.directory, parent)

    with {:ok, names} when length(names) <= map_size(allowed) <- File.ls(root) do
      Enum.reduce_while(names, {:ok, found}, fn name, {:ok, seen} ->
        rel = if parent == "", do: name, else: Path.join(parent, name)
        path = Path.join(root, name)

        with {:ok, expected} <- Map.fetch(allowed, rel),
             {:ok, %{uid: uid} = stat} when uid == cfg.uid <- File.lstat(path),
             {:ok, observed} <- classify(path, stat, expected),
             updated = Map.put(seen, rel, observed),
             {:ok, next} <-
               if(observed == :directory,
                 do: walk(cfg, allowed, rel, updated),
                 else: {:ok, updated}
               ) do
          {:cont, {:ok, next}}
        else
          _ -> {:halt, :error}
        end
      end)
    else
      _ -> :error
    end
  end

  defp classify(_, %{type: :directory, mode: mode}, :directory) when band(mode, 0o022) == 0,
    do: {:ok, :directory}

  defp classify(_, %{type: :regular, links: 1, size: size, mode: mode}, expected)
       when is_integer(expected) and size <= expected and band(mode, 0o022) == 0, do: {:ok, size}

  defp classify(_, %{type: :regular, links: 1, size: size}, :private_file) when size <= 1_048_576,
    do: {:ok, :private_file}

  defp classify(path, %{type: :symlink}, expected) when is_binary(expected) do
    case File.read_link(path) do
      {:ok, ^expected} -> {:ok, expected}
      _ -> :error
    end
  end

  defp classify(_, _, _), do: :error

  def remove(cfg, sha) do
    with true <- marker?(cfg, sha),
         {:ok, paths} <- inventory(cfg),
         :ok <- delete_entries(cfg.directory, Map.delete(paths, @marker)),
         true <- marker?(cfg, sha),
         {:ok, [@marker]} <- File.ls(cfg.directory),
         :ok <- File.rm(Path.join(cfg.directory, @marker)),
         :ok <- File.rmdir(cfg.directory) do
      :ok
    else
      _ -> {:error, :preserved}
    end
  end

  defp delete_entries(directory, paths) do
    paths
    |> Enum.sort_by(fn {name, _} -> -byte_size(name) end)
    |> Enum.reduce_while(:ok, fn {name, kind}, _ ->
      path = Path.join(directory, name)
      result = if kind == :directory, do: File.rmdir(path), else: File.rm(path)
      if result == :ok, do: {:cont, :ok}, else: {:halt, :error}
    end)
  end
end
