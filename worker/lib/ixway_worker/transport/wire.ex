defmodule IxwayWorker.Transport.Wire do
  @moduledoc """
  The closed, content-free v2 metadata subset used by the worker.
  Validate plain maps before comparing the full local deployment, admission
  deadline and owner epoch. Shape and digest alone confer no authority.
  """

  @invalid {:error, :invalid_document}
  @safe 9_007_199_254_740_991
  @session ~w(installation_id device_id device_boot_id enrollment_generation session_generation)
  @caps ~w(idle_v1 turn_v1 status_v1 tether_v6)
  @reasons ~w(idle paused active asleep on_battery outside_schedule pressure thermal contention missing_signal revoked draining blocked)

  @type kind ::
          :offer | :receipt | :identity | :availability | :assignment | :status_query | :outcome
  @type check :: :ok | {:error, :invalid_document}

  @doc "The worker speaks v2 over Tether wire revision 6 only."
  @spec offer() :: map()
  def offer,
    do: %{"schema_version" => 2, "min_version" => 2, "max_version" => 2, "capabilities" => @caps}

  @doc "Validate exact values and field sets. Offers must also negotiate on this transport."
  @spec validate(kind :: kind(), document :: term()) :: check()
  def validate(kind, document) do
    if valid?(kind, document), do: :ok, else: @invalid
  end

  @doc "Compare a serving identity with the independently authenticated device session."
  @spec current?(identity :: map(), receipt :: map()) :: boolean()
  def current?(identity, receipt) do
    valid?(:identity, identity) and valid?(:receipt, receipt) and
      identity["public_key_sha256"] == receipt["public_key_sha256"] and
      Map.take(identity["fence"], @session) === Map.take(receipt["fence"], @session)
  end

  defp valid?(
         :offer,
         %{
           "schema_version" => 2,
           "min_version" => min,
           "max_version" => max,
           "capabilities" => caps
         } = doc
       )
       when map_size(doc) == 4 and min in 1..2 and max in 2..65_535 and is_list(caps),
       do: length(caps) == 4 and @caps -- caps == []

  defp valid?(
         :receipt,
         %{
           "schema_version" => 1,
           "fence" => f,
           "channel_sha256" => cert,
           "public_key_sha256" => key,
           "scopes" => ["inventory:write", "desired:read"],
           "expires_at_ms" => expiry
         } = doc
       )
       when map_size(doc) == 6 and expiry in 1..@safe do
    valid?(:session, f) and digest?(cert) and digest?(key) and
      Map.take(f, ~w(runtime_id runtime_boot_id desired_generation)) ===
        %{"runtime_id" => nil, "runtime_boot_id" => nil, "desired_generation" => 0}
  end

  defp valid?(:session, f) when is_map(f) and map_size(f) == 8 do
    ids?(f, ~w(installation_id device_id device_boot_id)) and
      f["enrollment_generation"] in 1..@safe and f["session_generation"] in 1..@safe
  end

  defp valid?(:identity, %{"schema_version" => 2, "fence" => f} = doc) when map_size(doc) == 8 do
    valid?(:session, f) and ids?(f, ~w(runtime_id runtime_boot_id)) and
      f["desired_generation"] in 1..@safe and
      ids?(doc, ~w(resource_id deployment_id)) and
      Enum.all?(
        ~w(public_key_sha256 revision_sha256 policy_sha256 evidence_sha256),
        &digest?(doc[&1])
      )
  end

  defp valid?(
         :assignment,
         %{"schema_version" => 2, "operation" => "chat_completions", "identity" => identity} = doc
       )
       when map_size(doc) == 11 do
    valid?(:identity, identity) and ids?(doc, ~w(session_id turn_id attempt_id)) and
      doc["deadline_ms"] in 0..@safe and doc["owner_epoch"] in 1..@safe and
      doc["max_request_bytes"] in 1..4_194_304 and doc["max_response_bytes"] in 1..16_777_216 and
      doc["max_output_tokens"] in 1..8192
  end

  defp valid?(
         :availability,
         %{
           "schema_version" => 2,
           "identity" => identity,
           "reason" => reason,
           "available" => available,
           "owner_resume" => owner,
           "operator_resume" => operator
         } = doc
       )
       when map_size(doc) == 9 and reason in @reasons and is_boolean(owner) and
              is_boolean(operator) do
    valid?(:identity, identity) and available === (reason == "idle") and
      doc["sequence"] in 1..@safe and
      doc["observed_at_ms"] in 0..@safe and doc["valid_for_ms"] in 1..30_000
  end

  defp valid?(
         :status_query,
         %{"schema_version" => 2, "attempt_id" => id, "assignment_sha256" => hash} = doc
       )
       when map_size(doc) == 3, do: id?(id) and digest?(hash)

  defp valid?(
         :outcome,
         %{
           "schema_version" => 2,
           "attempt_id" => id,
           "assignment_sha256" => hash,
           "execution" => execution,
           "reason" => reason,
           "delivery" => delivery
         } = doc
       )
       when map_size(doc) == 6 and delivery in ~w(none partial complete),
       do: id?(id) and digest?(hash) and outcome?(execution, reason, delivery)

  defp valid?(_, _), do: false

  defp outcome?("refused_before_start", reason, "none"),
    do: reason in ~w(unavailable not_authorized invalid_request capacity deadline unsupported)

  defp outcome?("unknown", reason, _),
    do: reason in ~w(missing_record cancel_requested disconnected pending uncertain)

  defp outcome?("cancelled", "confirmed", _), do: true
  defp outcome?(execution, "none", _), do: execution in ~w(accepted completed)
  defp outcome?(_, _, _), do: false

  defp ids?(doc, names), do: Enum.all?(names, &id?(doc[&1]))

  defp id?(value),
    do:
      is_binary(value) and byte_size(value) in 1..128 and
        Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._:-]*\z/, value)

  defp digest?(value),
    do: is_binary(value) and byte_size(value) == 64 and Regex.match?(~r/\A[a-f0-9]{64}\z/, value)

  @doc "Hash the validated canonical assignment envelope, including contract and kind."
  @spec digest(assignment :: map()) :: {:ok, String.t()} | {:error, :invalid_document}
  def digest(assignment) do
    with :ok <- validate(:assignment, assignment) do
      bytes =
        canonical(%{
          "contract" => "ixway.inference-device",
          "kind" => "assignment",
          "document" => assignment
        })

      {:ok, Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)}
    end
  end

  # The assignment schema admits only nested objects, ASCII IDs and integers.
  defp canonical(value) when is_map(value) do
    pairs = for {key, item} <- Enum.sort(value), do: [:json.encode(key), ?:, canonical(item)]
    [?{, Enum.intersperse(pairs, ?,), ?}]
  end

  defp canonical(value), do: :json.encode(value)

  @doc "Verify that an outcome or query refers to this exact original assignment."
  @spec check_receipt(kind :: :status_query | :outcome, receipt :: map(), assignment :: map()) ::
          check()
  def check_receipt(kind, receipt, assignment) when kind in [:status_query, :outcome] do
    with :ok <- validate(kind, receipt),
         {:ok, hash} <- digest(assignment),
         true <-
           receipt["assignment_sha256"] == hash and
             receipt["attempt_id"] == assignment["attempt_id"] do
      :ok
    else
      _ -> @invalid
    end
  end
end
