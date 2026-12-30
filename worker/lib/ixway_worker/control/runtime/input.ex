defmodule IxwayWorker.Control.Runtime.Input do
  @moduledoc false

  alias IxwayWorker.Attachment.Recipe
  @limit 65_536
  @timeout 100
  @uuid ~r/\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/
  @label ~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/
  @keys ~w(installation_id device_id public_key_sha256 host server server_sha256 root port)a

  # Isolate each complete decision. A stuck source cannot block the local
  # owner or leave an unbounded reader behind if the owner also exits.
  def run(fun, fallback) do
    timeout = @timeout
    tag = make_ref()
    deadline = mono() + timeout

    child = fn ->
      Process.flag(:sensitive, true)
      {:ok, timer} = :timer.exit_after(timeout, self(), :kill)

      result =
        try do
          fun.()
        catch
          _, _ -> fallback
        after
          :timer.cancel(timer)
        end

      exit({tag, result})
    end

    {pid, ref} =
      :erlang.spawn_opt(child, [
        :monitor,
        {:max_heap_size, %{size: 131_072, kill: true, error_logger: false}}
      ])

    receive do
      {:DOWN, ^ref, :process, ^pid, {^tag, result}} ->
        if mono() < deadline, do: result, else: fallback

      {:DOWN, ^ref, :process, ^pid, _} ->
        fallback
    after
      timeout ->
        Process.exit(pid, :kill)
        Process.demonitor(ref, [:flush])
        fallback
    end
  catch
    _, _ -> fallback
  end

  def profile(source) do
    {:ok, %{channel: site, journal_dir: dir, owner_sha256: owner, runtime: runtime} = profile} =
      source.profile()

    true = map_size(profile) == 4 and bounded?(profile) and Recipe.digest?(owner)
    true = site?(site) and runtime?(dir, runtime)
    profile
  end

  def digest(profile), do: Recipe.sha(:erlang.term_to_binary(profile, [:deterministic]))

  def read(host, key), do: observation(host, key).value

  # Leave enough lifetime for the entire bounded decision to finish.
  def observation(host, key) do
    {:ok, record} = host.source.read(key)
    validate(host, record)
  end

  # Before binding and during publication the checkpoint must be usable
  # on its own. A serving check additionally validates the original
  # custody observation from this same read, with its own expiry.
  def witness(host, need) do
    {:ok, %{checkpoint: checkpoint, custody: custody} = pair} = host.source.witness()
    true = map_size(pair) == 2 and bounded?(pair)
    head = validate(host, checkpoint).value

    case need do
      :checkpoint ->
        unless is_nil(custody), do: envelope(host, custody)
        head

      :custody ->
        {head, validate(host, custody).value}
    end
  end

  defp validate(host, record) do
    %{observed_at_ms: wall, observed_mono_ms: tick, valid_for_ms: life} = envelope(host, record)
    true = fresh?(now() - wall, life) and fresh?(mono() - tick, life)
    record
  end

  defp envelope(%{digest: digest}, record) do
    %{
      profile_sha256: ^digest,
      observed_at_ms: wall,
      observed_mono_ms: tick,
      valid_for_ms: life,
      value: value
    } = record

    true = map_size(record) == 5 and bounded?(record) and is_map(value)
    true = life in 1..5000 and is_integer(wall) and wall > 0 and is_integer(tick)
    record
  end

  defp bounded?(term), do: :erlang.external_size(term) <= @limit
  defp fresh?(age, life), do: age >= 0 and age + @timeout < life
  defp mono, do: System.monotonic_time(:millisecond)
  defp now, do: System.system_time(:millisecond)

  defp site?(site) do
    Keyword.keyword?(site) and Enum.sort(Keyword.keys(site)) == Enum.sort(@keys) and
      Regex.match?(@uuid, site[:installation_id]) and Regex.match?(@uuid, site[:device_id]) and
      Recipe.digest?(site[:public_key_sha256]) and Recipe.digest?(site[:server_sha256]) and
      :inet.is_ip_address(site[:host]) and site[:port] in 1..65_535 and
      is_binary(site[:root]) and byte_size(site[:root]) in 1..16_384 and
      is_binary(site[:server]) and byte_size(site[:server]) in 1..128 and
      Enum.all?(String.split(site[:server], "."), &Regex.match?(@label, &1))
  end

  defp runtime?(
         journal,
         %{stage: stage, directory: dir, helper: helper, helper_sha256: sha, port: port} = cfg
       ) do
    paths = [journal, stage, dir, helper]

    map_size(cfg) == 5 and port in 1025..65_535 and port != 11_434 and
      Recipe.digest?(sha) and Path.basename(helper) == "ixway-connect-attachment" and
      Enum.all?(paths, &path?/1) and Enum.uniq(paths) == paths and
      Enum.all?(paths, fn root ->
        Enum.all?(paths -- [root], &(not String.starts_with?(&1, root <> "/")))
      end)
  end

  defp path?(p) do
    is_binary(p) and byte_size(p) in 2..900 and String.valid?(p) and
      not String.contains?(p, [<<0>>, "\r", "\n"]) and Path.type(p) == :absolute and
      Path.expand(p) == p
  end
end
