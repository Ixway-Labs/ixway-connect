defmodule IxwayWorker.Control.Runtime.Policy do
  @moduledoc false

  alias IxwayWorker.Attachment.{Plan, Recipe}
  alias IxwayWorker.Control.Runtime.Host
  alias IxwayWorker.Transport.Wire

  @withdrawals ~w(paused draining active asleep on_battery outside_schedule pressure thermal contention)a
  @keys ~w(installation_id device_id public_key_sha256 host server server_sha256 root port)a

  def site?(channel, proposed) do
    Keyword.keyword?(proposed) and Keyword.keyword?(channel) and
      Enum.sort(Keyword.keys(proposed)) === Enum.sort(@keys) and
      Enum.sort(proposed) === Enum.sort(Keyword.delete(channel, :current?)) and
      length(Keyword.get_values(channel, :current?)) == 1 and is_function(channel[:current?], 1)
  end

  def enrolled?(site, leaf, receipt) do
    Wire.validate(:receipt, receipt) == :ok and
      receipt["channel_sha256"] == leaf and
      receipt["public_key_sha256"] == site[:public_key_sha256] and
      receipt["fence"]["device_id"] == site[:device_id] and
      receipt["fence"]["installation_id"] == site[:installation_id]
  end

  # Use the same session fields as Wire.current?/2. Boot and evidence are
  # deliberately absent until the independently reviewed binding step.
  def template?(options, receipt) do
    with true <- Keyword.keyword?(options),
         id = options[:identity],
         true <- Recipe.template?(id),
         true <- id["resource_id"] == "mac-" <> receipt["fence"]["device_id"],
         true <- options[:owner_epoch] in 1..9_007_199_254_740_991,
         true <- Recipe.digest?(options[:inventory_sha256]) do
      id
      |> put_in(["fence", "runtime_boot_id"], "pending")
      |> Map.put("evidence_sha256", Recipe.pins().recipe_sha256)
      |> Wire.current?(receipt)
    else
      _ -> false
    end
  end

  def approved?(ctx, :apply, review),
    do: review === %{plan_sha256: ctx.plan_sha256, approvals: ctx.approvals}

  def approved?(ctx, :load, review), do: review === %{plan_sha256: ctx.plan_sha256}

  def binding?(ctx, review, receipt) do
    with %{identity: id} when map_size(review) == 4 <- review,
         true <-
           Map.delete(review, :identity) ===
             Map.take(ctx, [:owner_epoch, :inventory_sha256, :plan_sha256]),
         true <- Recipe.matches?(%{identity: ctx.template}, ctx.runtime_boot_id, id) do
      Wire.current?(id, receipt)
    else
      _ -> false
    end
  end

  # Loss of eligibility forbids positive admission immediately. Keep a
  # witnessed, unrevoked session able to publish a pressure withdrawal.
  def current(cfg, ctx) do
    with :ok <- cfg.current.(ctx.identity, ctx.owner_epoch) do
      Plan.guard(
        %{check: cfg.check, inventory_sha256: ctx.inventory_sha256},
        {:loaded, ctx.resident_bytes}
      )
    end
  end

  def witnessed?(host, cfg, receipt, ctx) do
    current(cfg, ctx) == :ok and custody?(host, cfg, receipt, ctx)
  catch
    _, _ -> false
  end

  # The controller also checks the local journal at bind and activation.
  def custody?(host, cfg, receipt, ctx) do
    with true <- maintained?(cfg.current.(ctx.identity, ctx.owner_epoch)),
         {:ok, %{inventory_sha256: inventory}} <- cfg.check.(),
         true <- inventory === ctx.inventory_sha256,
         {:ok, %{sequence: n, sha256: sha} = head}
         when map_size(head) == 2 and is_integer(n) and n >= 0 <- cfg.checkpoint.(),
         true <- Recipe.digest?(sha) do
      Host.custody?(host, receipt, ctx.identity, ctx.owner_epoch, ctx.inventory_sha256, head) ===
        true
    else
      _ -> false
    end
  catch
    _, _ -> false
  end

  defp maintained?(:ok), do: true
  defp maintained?({:error, reason}), do: reason in @withdrawals
  defp maintained?(_), do: false
end
