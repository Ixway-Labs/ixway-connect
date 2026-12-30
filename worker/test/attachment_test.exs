defmodule IxwayWorker.AttachmentTest do
  use ExUnit.Case, async: false
  alias IxwayWorker.Attachment
  alias IxwayWorker.Attachment.{Files, Plan, Probe, Recipe}

  @ip {127, 0, 0, 1}
  @sha String.duplicate("a", 64)
  @other String.duplicate("b", 64)
  @identity %{
    "schema_version" => 2,
    "resource_id" => "test-resource",
    "deployment_id" => "local-1",
    "fence" => %{
      "installation_id" => "installation",
      "device_id" => "device",
      "device_boot_id" => "boot",
      "enrollment_generation" => 1,
      "session_generation" => 1,
      "runtime_id" => "ollama",
      "runtime_boot_id" => nil,
      "desired_generation" => 1
    },
    "public_key_sha256" => @sha,
    "policy_sha256" => @sha,
    "revision_sha256" => Recipe.pins().revision_sha256,
    "evidence_sha256" => nil
  }

  defp budget do
    %{
      inventory_sha256: @sha,
      normal_pressure: true,
      eligible: true,
      memory_limit_bytes: 3_221_225_472,
      storage_limit_bytes: 2_147_483_648,
      disk_free_bytes: 2_147_483_648,
      observed_at_ms: System.system_time(:millisecond),
      observed_mono_ms: System.monotonic_time(:millisecond)
    }
  end

  setup do
    root =
      Path.join([
        File.cwd!(),
        "_build",
        "attachment-" <> Base.url_encode64(:crypto.strong_rand_bytes(12))
      ])

    File.mkdir!(root)
    File.chmod!(root, 0o700)
    on_exit(fn -> File.rm_rf!(root) end)
    stage = Path.join(root, "original")
    File.mkdir!(stage)
    source = Path.join(stage, "other.txt")
    File.write!(source, "retained")
    helper = Path.join(root, "ixway-connect-attachment")
    File.write!(helper, "not an executable")
    File.chmod!(helper, 0o600)
    {listener, port} = listener()
    :gen_tcp.close(listener)

    options = [
      directory: Path.join(root, "owned"),
      stage: stage,
      helper: helper,
      helper_sha256: @sha,
      port: port,
      identity: @identity,
      owner_epoch: 1,
      inventory_sha256: @sha,
      check: fn -> {:ok, budget()} end,
      drained?: fn -> true end
    ]

    {:ok, cfg} = Plan.config(options)
    %{options: options, cfg: cfg, plan: Plan.describe(cfg), source: source}
  end

  defp listener do
    {:ok, l} = :gen_tcp.listen(0, [:binary, active: false, ip: @ip])
    {:ok, port} = :inet.port(l)
    {l, port}
  end

  test "the owned plan includes disk overlap, versioned pins and all review decisions", c do
    assert c.plan.authority == :none
    assert c.plan.mode == :owned_only
    assert c.plan.storage_bytes == 1_906_365_525
    assert c.plan.additional_free_bytes == 1_309_401_746
    assert c.plan.recipe.weights_sha256 != c.plan.recipe.artifact_sha256
    assert c.plan.recipe.context_tokens == 2048 and c.plan.recipe.max_parallel == 1
    assert Enum.sum(for {_, bytes, _} <- Recipe.files(), do: bytes) == 596_963_779
    assert Enum.sum(for {_, size} <- Recipe.runtime(), is_integer(size), do: size) == 645_329_103
    assert map_size(Recipe.runtime()) == 57
    assert Enum.count(Recipe.runtime(), fn {_, spec} -> is_binary(spec) end) == 10
    refute Enum.any?(Recipe.runtime(), fn {name, _} -> name =~ "/._" end)
    assert Plan.describe(c.cfg) == c.plan
    assert Plan.approved?(c.cfg, c.plan.sha256, c.plan.approvals)

    for approval <- c.plan.approvals do
      refute Plan.approved?(c.cfg, c.plan.sha256, List.delete(c.plan.approvals, approval))
    end

    for changed <- [
          %{c.cfg | port: c.cfg.port + 1},
          %{c.cfg | owner_epoch: 2},
          %{c.cfg | inventory_sha256: @other},
          put_in(c.cfg, [:identity, "fence", "desired_generation"], 2)
        ] do
      refute Plan.approved?(changed, c.plan.sha256, c.plan.approvals)
    end
  end

  test "unknown files, unsigned helper, existing services and changed source fail closed", c do
    assert {:error, :unverified_source} = Attachment.preview(c.options)

    for change <- [
          [port: 11_434],
          [port: 0],
          [stage: "/unavailable"],
          [directory: c.cfg.stage],
          [command: "other"],
          [identity: %{@identity | "revision_sha256" => @other}]
        ] do
      assert {:error, :invalid_plan} = Plan.config(Keyword.merge(c.options, change))
    end

    {:ok, owner} = Attachment.start_link(c.options)
    assert {:error, :consent_required} = Attachment.apply_plan(owner, c.plan.sha256, [])

    assert {:error, :unverified_source} =
             Attachment.apply_plan(owner, c.plan.sha256, c.plan.approvals)

    assert {:error, :not_bound} = Attachment.authorize(owner, %{})
    assert {:error, :handoff_refused} = Attachment.verify_socket(owner, %{}, :unknown)

    assert {:error, :invalid_state} =
             Attachment.seal_diagnostic(owner, c.plan.sha256, "unknown", :unknown)

    assert {:error, :invalid_state} = Attachment.load(owner, c.plan.sha256)
    assert :ok = Attachment.disconnect(owner)
    refute File.exists?(c.cfg.directory)
    assert File.read!(c.source) == "retained"
  end

  test "only the exact unbound boot can seal once and a failed custody check closes admission",
       c do
    for change <- [
          %{drained?: fn -> false end},
          %{check: fn -> {:ok, %{budget() | observed_at_ms: 1}} end},
          %{check: fn -> {:ok, %{budget() | normal_pressure: false}} end},
          %{check: fn -> {:ok, %{budget() | memory_limit_bytes: nil}} end}
        ] do
      # Exercise refusal transitions without a running engine.
      {:ok, owner} = Attachment.start_link(c.options)
      initial = :sys.get_state(owner)
      GenServer.stop(owner)
      loaded = %{initial | cfg: Map.merge(c.cfg, change), phase: :loaded, boot: "boot", size: 1}
      seal = {:seal_diagnostic, c.plan.sha256, "boot", :unknown}

      for wrong <- [put_elem(seal, 1, @other), put_elem(seal, 2, "old")] do
        assert {:reply, {:error, :invalid_state}, ^loaded} =
                 Attachment.handle_call(wrong, nil, loaded)
      end

      assert {:reply, {:error, :diagnostic_refused}, %{phase: :withheld, identity: nil} = closed} =
               Attachment.handle_call(seal, nil, loaded)

      for message <- [seal, {:bind, @identity}, {:load, c.plan.sha256}] do
        assert {:reply, {:error, :invalid_state}, ^closed} =
                 Attachment.handle_call(message, nil, closed)
      end
    end
  end

  test "critical facts and clocks must be current before each handoff", c do
    assert :ok = Plan.guard(c.cfg, :install)

    for change <- [
          %{normal_pressure: false},
          %{eligible: false},
          %{inventory_sha256: @other},
          %{observed_at_ms: budget().observed_at_ms - 15_001},
          %{observed_mono_ms: budget().observed_mono_ms - 15_001},
          %{observed_at_ms: budget().observed_at_ms + 60_000}
        ] do
      assert {:error, :ineligible} =
               Plan.guard(
                 %{c.cfg | check: fn -> {:ok, Map.merge(budget(), change)} end},
                 :install
               )
    end

    assert {:error, :ineligible} =
             Plan.guard(%{c.cfg | check: fn -> raise "no facts" end}, :install)

    for {field, value, reason} <- [
          {:memory_limit_bytes, 1_106_247_679, :memory_limit},
          {:disk_free_bytes, c.plan.additional_free_bytes - 1, :low_disk},
          {:storage_limit_bytes, c.plan.storage_bytes - 1, :storage_limit}
        ] do
      assert {:error, ^reason} =
               Plan.guard(
                 %{c.cfg | check: fn -> {:ok, Map.put(budget(), field, value)} end},
                 :install
               )
    end

    assert {:error, :memory_limit} = Plan.guard(c.cfg, {:loaded, 3_221_225_473})
  end

  test "failure after reserve requires an independent fence and explicit removal", c do
    sha = c.plan.sha256
    :ok = Files.reserve(c.cfg, sha)
    assert {:error, :ownership_required} = Files.reserve(c.cfg, sha)
    File.write!(Path.join(c.cfg.directory, "runtime.tgz"), "interrupted")
    {:ok, owner} = Attachment.start_link(c.options)
    assert {:ok, %{phase: :recovery_required}} = Attachment.status(owner)
    assert {:error, :recovery_required} = Attachment.apply_plan(owner, sha, c.plan.approvals)
    assert {:error, :invalid_state} = Attachment.uninstall(owner, sha, :remove_owned)
    assert {:error, :fence_required} = Attachment.disconnect(owner)
    assert {:error, :fence_required} = Attachment.recover(owner, sha, fn _ -> :unknown end)
    assert :ok = Attachment.recover(owner, sha, fn ^sha -> :ok end)
    assert :ok = Attachment.uninstall(owner, sha, :remove_owned)
    assert :ok = Attachment.uninstall(owner, sha, :remove_owned)
    refute File.exists?(c.cfg.directory)
    assert File.read!(c.source) == "retained"
  end

  test "cleanup preserves unrelated contents and rejects unexpected aliases and changed owners",
       c do
    sha = c.plan.sha256
    :ok = Files.reserve(c.cfg, sha)
    extra = Path.join(c.cfg.directory, "untouched")
    File.write!(extra, "data")
    assert {:error, :preserved} = Files.remove(c.cfg, sha)
    assert File.read!(extra) == "data"
    File.rm!(extra)
    runtime = Path.join(c.cfg.directory, "runtime")
    File.mkdir!(runtime)
    File.chmod!(runtime, 0o700)
    alias_path = Path.join(runtime, "libggml.dylib")
    File.ln_s!(c.source, alias_path)
    assert {:error, :preserved} = Files.remove(c.cfg, sha)
    File.rm!(alias_path)
    File.ln_s!(Map.fetch!(Recipe.runtime(), "libggml.dylib"), alias_path)
    assert {:error, :preserved} = Files.remove(c.cfg, @other)
    assert :ok = Files.remove(c.cfg, sha)
    assert File.read!(c.source) == "retained"
  end

  test "binding checks session, digest, boot, epoch, operation and ceilings", c do
    id =
      @identity
      |> put_in(["fence", "runtime_boot_id"], "boot-2")
      |> Map.put("evidence_sha256", @sha)

    assert Recipe.matches?(c.cfg, "boot-2", id)
    refute Recipe.matches?(c.cfg, "old", id)

    for bad <- [
          put_in(id["fence"]["session_generation"], 3),
          %{id | "policy_sha256" => @other},
          %{id | "revision_sha256" => @other},
          %{id | "deployment_id" => "other"},
          %{id | "evidence_sha256" => nil}
        ] do
      refute Recipe.matches?(c.cfg, "boot-2", bad)
    end

    now = System.system_time(:millisecond)

    request = %{
      "schema_version" => 2,
      "identity" => id,
      "operation" => "chat_completions",
      "session_id" => "s",
      "turn_id" => "turn",
      "attempt_id" => "attempt",
      "owner_epoch" => 1,
      "max_request_bytes" => 512,
      "max_response_bytes" => 32768,
      "max_output_tokens" => 16,
      "deadline_ms" => now + 12_000
    }

    assert Recipe.valid?(id, 1, request)

    for invalid <- [
          %{request | "max_request_bytes" => 513},
          %{request | "max_response_bytes" => 32769},
          %{request | "max_output_tokens" => 17},
          %{request | "owner_epoch" => 2},
          %{request | "deadline_ms" => now - 1},
          %{request | "deadline_ms" => now + 30_000},
          %{request | "operation" => "unknown"},
          Map.put(request, "url", "ignored")
        ] do
      refute Recipe.valid?(id, 1, invalid)
    end
  end

  test "an unrelated listener cannot be adopted and its port remains occupied" do
    {l, port} = listener()
    refute Probe.vacant?(port)
    refute Probe.vacant?(port, :fenced_cleanup)
    {:ok, first} = :gen_tcp.connect(@ip, port, [:binary, active: false])
    {:ok, service} = :gen_tcp.accept(l, 500)
    assert {:ok, remote} = Probe.socket(port, first)
    assert {:ok, {@ip, ^remote}} = :inet.peername(service)
    assert :error = Probe.socket(port + 1, first)
    for fd <- [first, service, l], do: :gen_tcp.close(fd)
  end

  test "file validation covers length, content drift, aliases and helper permissions", c do
    File.chmod!(c.source, 0o600)
    hash = Files.digest(c.source)
    assert :ok = Files.verify(c.source, 8, hash)
    assert {:error, _} = Files.verify(c.source, 9, hash)
    File.write!(c.source, "modified")
    assert {:error, _} = Files.verify(c.source, 8, hash)
    alias_path = Path.join(c.cfg.stage, "alias")
    File.ln_s!(c.source, alias_path)
    assert {:error, _} = Files.verify(alias_path, 8, Files.digest(c.source))
    cfg = %{c.cfg | helper_sha256: Files.digest(c.cfg.helper)}
    assert {:error, _} = Files.helper(cfg)
    File.chmod!(cfg.helper, 0o700)
    assert :ok = Files.helper(cfg)
    File.chmod!(cfg.helper, 0o722)
    assert {:error, _} = Files.helper(cfg)
  end

  defp item do
    %{
      "name" => "qwen2.5:0.5b",
      "model" => "qwen2.5:0.5b",
      "digest" => Recipe.pins().artifact_sha256,
      "details" => %{"quantization_level" => "Q4_K_M"},
      "size" => 482_000_000,
      "context_length" => 2048
    }
  end

  defp responses(documents, run, {l, port} \\ listener()) do
    parent = self()

    task =
      Task.async(fn ->
        for document <- documents do
          {:ok, fd} = :gen_tcp.accept(l, 2000)
          {:ok, {@ip, source}} = :inet.peername(fd)
          {:ok, message} = :gen_tcp.recv(fd, 0, 1500)
          send(parent, {:probe, source, message})
          bytes = IO.iodata_to_binary(:json.encode(document))

          :ok =
            :gen_tcp.send(fd, [
              "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ",
              Integer.to_string(byte_size(bytes)),
              "\r\n\r\n",
              bytes
            ])

          :gen_tcp.close(fd)
        end
      end)

    result =
      run.(port, fn peer ->
        send(parent, {:verified, peer})
        :ok
      end)

    Task.await(task)
    :gen_tcp.close(l)
    result
  end

  test "only a pinned empty server receives the fixed prompt-free preload" do
    docs = [
      %{"version" => "0.40.26"},
      %{"models" => [item()]},
      %{"models" => []},
      %{"done" => true, "done_reason" => "load"},
      %{"models" => [item()]}
    ]

    assert {:ok, 482_000_000} = responses(docs, &Probe.load/2)

    for line <- [
          "GET /api/version",
          "GET /api/tags",
          "GET /api/ps",
          "POST /api/generate",
          "GET /api/ps"
        ] do
      assert_receive {:verified, peer}
      assert_receive {:probe, ^peer, message}
      assert String.starts_with?(message, line <> " HTTP/1.1")
      refute message =~ "Authorization"

      if String.starts_with?(line, "POST") do
        [_, body] = :binary.split(message, "\r\n\r\n")

        assert :json.decode(body) == %{
                 "model" => "qwen2.5:0.5b",
                 "stream" => false,
                 "keep_alive" => "1m",
                 "options" => %{"num_ctx" => 2048, "temperature" => 0}
               }
      end
    end
  end

  test "version, cloud backing, digest, quantization, shared residency and context must match" do
    v = %{"version" => "0.40.26"}
    t = %{"models" => [item()]}

    for series <- [
          [%{"version" => "0.39"}],
          [v, %{"models" => []}],
          [v, t, t],
          [v, %{"models" => [Map.put(item(), "remote_host", "unapproved")]}],
          [v, %{"models" => [%{item() | "digest" => @other}]}],
          [v, %{"models" => [put_in(item(), ["details", "quantization_level"], "other")]}]
        ] do
      assert {:error, _} = responses(series, &Probe.load/2)
    end

    assert {:error, _} =
             responses([%{"models" => [%{item() | "context_length" => 4096}]}], &Probe.resident/2)

    assert {:error, _} = responses([%{"models" => [item(), item()]}], &Probe.resident/2)
  end

  test "a socket which failed the ownership check receives zero HTTP bytes" do
    {l, port} = listener()
    assert {:error, :unverified_runtime} = Probe.empty(port, fn _ -> {:error, :not_owned} end)
    {:ok, fd} = :gen_tcp.accept(l, 500)
    assert {:error, :closed} = :gen_tcp.recv(fd, 0, 500)
    :gen_tcp.close(fd)
    :gen_tcp.close(l)
  end

  # Exercise the real loopback and attachment checks. Only the helper's
  # answers to CURRENT and SOCKET are synthetic. No engine is launched.
  defp identity do
    @identity
    |> put_in(["fence", "runtime_boot_id"], "boot")
    |> Map.put("evidence_sha256", @sha)
  end

  defp owned(c, port, phase) do
    child =
      Port.open({:spawn_executable, ~c"/bin/sh"}, [
        :binary,
        :use_stdio,
        line: 96,
        env: Enum.map(System.get_env(), fn {name, _} -> {String.to_charlist(name), false} end),
        args: [
          ~c"-c",
          ~c"while read -r op arg; do case $op in CURRENT|SOCKET) echo OK;; *) exit 1;; esac; done"
        ]
      ])

    %{
      cfg: %{c.cfg | port: port},
      sha: c.plan.sha256,
      phase: phase,
      child: child,
      boot: "boot",
      identity: if(phase == :bound, do: identity()),
      size: item()["size"]
    }
  end

  defp observe(c, models, phase, operation) do
    result =
      responses([%{"models" => models}], fn port, _ ->
        state = owned(c, port, phase)

        try do
          {:reply, reply, _} = Attachment.handle_call(operation, nil, state)
          reply
        after
          Port.close(state.child)
        end
      end)

    assert_receive {:probe, _, "GET /api/ps HTTP/1.1" <> _}
    result
  end

  test "binding refuses resident size drift even when the changed size fits the budget", c do
    id = identity()

    assert :ok = observe(c, [item()], :loaded, {:bind, id})

    for size <- [481_999_999, 482_000_001] do
      assert {:error, :binding_refused} =
               observe(c, [%{item() | "size" => size}], :loaded, {:bind, id})
    end
  end

  test "a live child alone cannot advertise an evicted or changed model", c do
    assert {:ok, %{phase: :bound, resident_bytes: 482_000_000}} =
             observe(c, [item()], :bound, :status)

    for models <- [[], [%{item() | "size" => 481_999_999}], [item(), item()]] do
      assert {:error, :unverified_residency} = observe(c, models, :bound, :status)
    end
  end

  test "a stalled local model check cannot leave the child available", c do
    {listener, port} = listener()

    probe =
      Task.async(fn ->
        state = owned(c, port, :bound)

        try do
          Attachment.handle_call(:status, nil, state)
        after
          Port.close(state.child)
        end
      end)

    assert {:ok, fd} = :gen_tcp.accept(listener, 2000)
    assert {:ok, "GET /api/ps " <> _} = :gen_tcp.recv(fd, 0, 500)
    # Withhold the reply. A refresh must abandon its socket well before
    # the longer 1.5 second diagnostic timeout, even with a live child.
    assert {:error, :closed} = :gen_tcp.recv(fd, 0, 1000)
    assert {:reply, {:error, :unverified_residency}, _} = Task.await(probe)
    :gen_tcp.close(fd)
    :gen_tcp.close(listener)
  end

  test "a residency request whose ownership check used its budget sends no bytes" do
    {listener, port} = listener()
    delayed = fn _ -> Process.sleep(75) end
    assert {:error, :unverified_residency} = Probe.resident(port, delayed, 50)
    assert {:ok, fd} = :gen_tcp.accept(listener, 500)
    assert {:error, :closed} = :gen_tcp.recv(fd, 0, 500)
    :gen_tcp.close(fd)
    :gen_tcp.close(listener)
  end

  test "the final socket check rejects eviction and size drift before writing a turn", c do
    for models <- [[item()], [], [%{item() | "size" => 482_000_001}]] do
      {listener, port} = listener()
      {:ok, socket} = :gen_tcp.connect(@ip, port, [:binary, active: false])
      {:ok, server} = :gen_tcp.accept(listener, 500)
      state = owned(c, port, :bound)

      request = %{
        "schema_version" => 2,
        "identity" => state.identity,
        "operation" => "chat_completions",
        "session_id" => "s",
        "turn_id" => "turn",
        "attempt_id" => "attempt",
        "owner_epoch" => 1,
        "max_request_bytes" => 512,
        "max_response_bytes" => 32768,
        "max_output_tokens" => 16,
        "deadline_ms" => System.system_time(:millisecond) + 12_000
      }

      try do
        verify = fn _, _ -> Attachment.handle_call({:verify, request, socket}, nil, state) end
        expected = if models == [item()], do: :ok, else: {:error, :handoff_refused}

        assert {:reply, ^expected, _} =
                 responses([%{"models" => models}], verify, {listener, port})

        assert_receive {:probe, _, "GET /api/ps HTTP/1.1" <> _}
        :gen_tcp.close(socket)
        assert {:error, :closed} = :gen_tcp.recv(server, 0, 500)
      after
        Port.close(state.child)
        :gen_tcp.close(socket)
        :gen_tcp.close(server)
        :gen_tcp.close(listener)
      end
    end
  end
end
