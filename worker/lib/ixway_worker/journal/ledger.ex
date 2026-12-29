defmodule IxwayWorker.Journal.Ledger do
  @moduledoc false

  alias IxwayWorker.Transport.Wire

  @max 4_096
  @integer 9_007_199_254_740_991
  @terminal ~w(refused_before_start completed cancelled)
  @phases ~w(pending submitted accepted missing) ++ @terminal
  @refusals [:invalid_request, :capacity, :deadline, :unsupported, :unavailable, :not_authorized]
  @fields ~w(schema sequence nonce fence entries blocked)
  @binding ~w(resource identity epoch enrollment session desired)
  @record ~w(sha turn phase reason delivery resolved proof)

  def empty do
    %{
      "schema" => 1,
      "nonce" => hash(:crypto.strong_rand_bytes(32)),
      "sequence" => 0,
      "fence" => %{},
      "entries" => %{},
      "blocked" => false
    }
  end

  def valid?(ledger) do
    fields?(ledger, @fields) and ledger["schema"] === 1 and
      ledger["sequence"] in 0..@integer and digest?(ledger["nonce"]) and
      is_boolean(ledger["blocked"]) and fence?(ledger["fence"]) and
      is_map(ledger["entries"]) and map_size(ledger["entries"]) <= @max and
      Enum.all?(ledger["entries"], &record?/1)
  end

  defp fields?(map, keys),
    do: is_map(map) and map_size(map) == length(keys) and Enum.all?(keys, &Map.has_key?(map, &1))

  defp digest?(value),
    do: is_binary(value) and byte_size(value) == 64 and Regex.match?(~r/\A[a-f0-9]{64}\z/, value)

  defp fence?(fence) when fence == %{}, do: true

  defp fence?(fence) do
    fields?(fence, @binding) and digest?(fence["resource"]) and digest?(fence["identity"]) and
      Enum.all?(~w(epoch enrollment session desired), &(fence[&1] in 1..@integer))
  end

  defp record?({id, row}) do
    fields?(row, @record) and row["phase"] in @phases and
      (row["turn"] == "" or digest?(row["turn"])) and
      (row["proof"] == "" or digest?(row["proof"])) and
      row["resolved"] in 0..@integer and terminal?(row) == row["resolved"] > 0 and
      Wire.validate(:outcome, outcome(id, row)) == :ok
  end

  def hash(value),
    do: :crypto.hash(:sha256, value) |> Base.encode16(case: :lower)

  defp fingerprint(value), do: value |> :erlang.term_to_binary([:deterministic]) |> hash()

  def fence(ledger, identity, epoch) do
    with :ok <- Wire.validate(:identity, identity),
         true <- epoch in 1..@integer do
      source = identity["fence"]
      resource = [source["installation_id"], source["device_id"], identity["resource_id"]]

      next = %{
        "resource" => fingerprint(resource),
        "identity" => fingerprint(identity),
        "epoch" => epoch,
        "enrollment" => source["enrollment_generation"],
        "session" => source["session_generation"],
        "desired" => source["desired_generation"]
      }

      if advances?(ledger["fence"], next) and not ledger["blocked"] do
        {:ok, %{ledger | "fence" => next}}
      else
        {:error, :stale_authority}
      end
    else
      _ -> {:error, :invalid_document}
    end
  end

  defp advances?(before, _next) when before == %{}, do: true

  defp advances?(before, next) do
    cond do
      before["resource"] != next["resource"] -> false
      before["epoch"] > next["epoch"] -> false
      before["enrollment"] != next["enrollment"] -> before["enrollment"] < next["enrollment"]
      before["session"] > next["session"] -> false
      before["desired"] > next["desired"] -> false
      before["session"] < next["session"] or before["desired"] < next["desired"] -> true
      true -> before["identity"] == next["identity"]
    end
  end

  def next(ledger), do: Map.update!(ledger, "sequence", &(&1 + 1))
  def put(ledger, id, row), do: put_in(ledger, ["entries", id], row)
  def terminal?(row), do: row["phase"] in @terminal

  def holds(ledger) do
    for {id, row} <- ledger["entries"], not terminal?(row), do: query(id, row["sha"])
  end

  def query(id, digest),
    do: %{"schema_version" => 2, "attempt_id" => id, "assignment_sha256" => digest}

  def fetch(ledger, query) do
    with :ok <- Wire.validate(:status_query, query) do
      case ledger["entries"][query["attempt_id"]] do
        nil ->
          :missing

        row ->
          if row["sha"] == query["assignment_sha256"],
            do: {:ok, row},
            else: {:error, :assignment_mismatch}
      end
    end
  end

  def pending(ledger, assignment, digest, limit) do
    id = assignment["attempt_id"]
    turn = fingerprint([assignment["session_id"], assignment["turn_id"]])
    entries = ledger["entries"]
    prior = entries[id]

    cond do
      ledger["blocked"] -> {:error, :recovery_required}
      prior && prior["sha"] == digest -> {:error, :duplicate}
      prior != nil -> {:error, :assignment_mismatch}
      map_size(entries) >= limit -> {:error, :ledger_full}
      Enum.any?(entries, fn {_id, row} -> row["turn"] == turn end) -> {:error, :turn_conflict}
      true -> {:ok, row(digest, turn, "pending", "pending")}
    end
  end

  # A verified status request for an absent attempt is evidence of a gap,
  # not a free slot. Keep room for missing records above the admission limit.
  # At the absolute bound, quarantine the entire ledger instead of evicting.
  def missing(ledger, query) do
    record = row(query["assignment_sha256"], "", "missing", "missing_record")

    updated =
      if map_size(ledger["entries"]) < @max do
        put(ledger, query["attempt_id"], record)
      else
        %{ledger | "blocked" => true}
      end

    {updated, record}
  end

  defp row(sha, turn, phase, reason) do
    %{
      "sha" => sha,
      "turn" => turn,
      "phase" => phase,
      "reason" => reason,
      "delivery" => "none",
      "resolved" => 0,
      "proof" => ""
    }
  end

  def outcome(id, row) do
    execution =
      cond do
        terminal?(row) -> row["phase"]
        row["phase"] == "accepted" and row["reason"] == "none" -> "accepted"
        true -> "unknown"
      end

    Map.merge(query(id, row["sha"]), %{
      "execution" => execution,
      "reason" => row["reason"],
      "delivery" => row["delivery"]
    })
  end

  def uncertain(%{"reason" => reason} = row) when reason in ["pending", "none"],
    do: if(terminal?(row), do: row, else: %{row | "reason" => "uncertain"})

  def uncertain(row), do: row

  def request_cancel(%{"phase" => phase} = row)
      when phase not in @terminal and phase != "missing",
      do: %{row | "reason" => "cancel_requested"}

  def request_cancel(row), do: row

  def submit(row), do: %{row | "phase" => "submitted", "reason" => "uncertain"}

  def progress(%{"phase" => phase}, _event) when phase in @terminal, do: {:error, :terminal}

  def progress(%{"reason" => "disconnected"}, event) when event in [:partial, :complete],
    do: {:error, :disconnected}

  def progress(row, event) when event in [:accepted, :partial, :complete] do
    delivery =
      cond do
        event == :complete or row["delivery"] == "complete" -> "complete"
        event == :partial -> "partial"
        true -> row["delivery"]
      end

    reason =
      if row["reason"] in ~w(disconnected cancel_requested), do: row["reason"], else: "none"

    {:ok, %{row | "phase" => "accepted", "delivery" => delivery, "reason" => reason}}
  end

  def progress(row, :disconnected) do
    if row["reason"] == "cancel_requested",
      do: {:ok, row},
      else: {:ok, %{row | "reason" => "disconnected"}}
  end

  def progress(row, :uncertain), do: {:ok, uncertain(row)}
  def progress(_row, _event), do: {:error, :invalid_event}

  def refuse(%{"phase" => "pending"} = row, reason, now) when reason in @refusals,
    do: {:ok, terminal(row, "refused_before_start", Atom.to_string(reason), now)}

  def refuse(_row, _reason, _now), do: {:error, :invalid_refusal}

  def finish(row, result, now) when result in [:completed, :cancelled] do
    execution = Atom.to_string(result)
    reason = if result == :completed, do: "none", else: "confirmed"

    cond do
      row["phase"] == execution -> {:ok, row}
      terminal?(row) -> {:error, :terminal_conflict}
      true -> {:ok, terminal(row, execution, reason, now)}
    end
  end

  def finish(_row, _result, _now), do: {:error, :invalid_event}

  def verify(row, verdict, ref, now) do
    result =
      case verdict do
        :not_started ->
          if row["phase"] in ~w(missing pending submitted) and row["delivery"] == "none",
            do: {:ok, terminal(row, "refused_before_start", "unavailable", now)},
            else: {:error, :terminal_conflict}

        other ->
          finish(row, other, now)
      end

    with {:ok, terminal} <- result, do: {:ok, %{terminal | "proof" => hash(ref)}}
  end

  defp terminal(row, execution, reason, now),
    do: %{row | "phase" => execution, "reason" => reason, "resolved" => now}
end
