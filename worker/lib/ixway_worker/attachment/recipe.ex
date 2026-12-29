defmodule IxwayWorker.Attachment.Recipe do
  @moduledoc false
  alias IxwayWorker.Transport.Wire

  @recipe %{
    model: "qwen2.5:0.5b",
    license: "Apache-2.0",
    source: "https://registry.ollama.ai/v2/library/qwen2.5/manifests/0.5b",
    model_storage_bytes: 397_822_176,
    artifact_sha256: "a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67",
    weights_sha256: "c5396e06af294bd101b30dce59131a76d2b773e76950acc870eda801d3ab0515",
    runtime_source:
      "https://github.com/ollama/ollama/releases/download/v0.40.26/ollama-darwin.tgz",
    runtime_version: "0.40.26",
    runtime_license: "MIT",
    runtime_executable_sha256: "eb6748dab8cc8ce7500ab0be0b7004b0b57fe888d8733087650ab5c928d9efe5",
    runtime_tree_sha256: "0e29f6b25c67c22819d7a9da4bd1df32e2658bd295016b162b4eae73ba368ef4",
    runtime_archive_sha256: "9398294c675959cbe0e01aa87682dc01efd36a38d307eaa7ce1ba4bae040ab3c",
    runtime_archive_bytes: 199_141_603,
    recipe_sha256: "4f5575c2e3323017e088025c29f1b2ac0eaebc56e328e400b6b5a3a05794eeab",
    revision_sha256: "c03d5445d8348e90d09ac07725e171c4ac3e626b842aca3f8b125a8d672d2fa4",
    context_tokens: 2048,
    max_parallel: 1,
    quantization: "Q4_K_M",
    max_input_bytes: 512,
    max_response_bytes: 32768,
    max_output_tokens: 16,
    max_storage_bytes: 2_147_483_648,
    workload: "synthetic_chat",
    adapters: [],
    kv_cache: "f16",
    parser: "runtime_default",
    protocol: "openai_chat",
    temperature: 0,
    template_sha256: "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175",
    deadline_ms: 15000,
    estimated_memory_bytes: 1_106_247_680,
    runtime_team: "3MU9H2V9Y9",
    installed_bytes: 645_329_103
  }

  @files [
    {"downloads/runtime.tgz", @recipe.runtime_archive_bytes, @recipe.runtime_archive_sha256},
    {"models/manifests/registry.ollama.ai/library/qwen2.5/0.5b", 857, @recipe.artifact_sha256},
    {"models/blobs/sha256-005f95c7475154a17e84b85cd497949d6dd2a4f9d77c096e3c66e4d9c32acaf5", 490,
     "005f95c7475154a17e84b85cd497949d6dd2a4f9d77c096e3c66e4d9c32acaf5"},
    {"models/blobs/sha256-c5396e06af294bd101b30dce59131a76d2b773e76950acc870eda801d3ab0515",
     397_807_936, "c5396e06af294bd101b30dce59131a76d2b773e76950acc870eda801d3ab0515"},
    {"models/blobs/sha256-66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e", 68,
     "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"},
    {"models/blobs/sha256-eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175", 1482,
     "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"},
    {"models/blobs/sha256-832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e",
     11343, "832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e"}
  ]

  # The reviewed Darwin archive has flat, relative library aliases.
  @runtime %{
    "CPP_HTTPLIB_LICENSE" => 1075,
    "DLPACK_LICENSE" => 11345,
    "FMT_LICENSE" => 1431,
    "GO_LICENSE" => 171_861,
    "LLAMA_CPP_LICENSE" => 1078,
    "LLAMA_CPP_VENDORS_LICENSE" => 59851,
    "MLX_C_LICENSE" => 1067,
    "MLX_LICENSE" => 1066,
    "PICOJSON_LICENSE" => 1414,
    "XGRAMMAR_LICENSE" => 11357,
    "XGRAMMAR_NOTICE" => 54,
    "libggml-base.1.3.0.dylib" => 876_416,
    "libggml-base.1.dylib" => "libggml-base.1.3.0.dylib",
    "libggml-base.dylib" => "libggml-base.1.dylib",
    "libggml-blas.so" => 52560,
    "libggml-cpu-alderlake.so" => 1_682_736,
    "libggml-cpu-cannonlake.so" => 1_997_408,
    "libggml-cpu-cascadelake.so" => 1_969_904,
    "libggml-cpu-cooperlake.so" => 1_970_016,
    "libggml-cpu-haswell.so" => 1_695_120,
    "libggml-cpu-icelake.so" => 1_978_160,
    "libggml-cpu-ivybridge.so" => 1_535_232,
    "libggml-cpu-piledriver.so" => 1_547_536,
    "libggml-cpu-sandybridge.so" => 1_529_456,
    "libggml-cpu-sapphirerapids.so" => 2_212_912,
    "libggml-cpu-skylakex.so" => 1_989_152,
    "libggml-cpu-sse42.so" => 1_155_680,
    "libggml-cpu-x64.so" => 1_163_936,
    "libggml-cpu-zen4.so" => 1_978_272,
    "libggml.1.3.0.dylib" => 57728,
    "libggml.1.dylib" => "libggml.1.3.0.dylib",
    "libggml.dylib" => "libggml.1.dylib",
    "libllama-common.1.2.0.dylib" => 6_144_816,
    "libllama-common.1.dylib" => "libllama-common.1.2.0.dylib",
    "libllama-common.dylib" => "libllama-common.1.dylib",
    "libllama-quantize-impl.dylib" => 117_344,
    "libllama-server-impl.dylib" => 4_800_448,
    "libllama.1.2.0.dylib" => 5_223_360,
    "libllama.1.dylib" => "libllama.1.2.0.dylib",
    "libllama.dylib" => "libllama.1.dylib",
    "libmtmd.1.2.0.dylib" => 2_900_896,
    "libmtmd.1.dylib" => "libmtmd.1.2.0.dylib",
    "libmtmd.dylib" => "libmtmd.1.dylib",
    "llama-quantize" => 14_065_840,
    "llama-server" => 23_922_304,
    "mlx_metal_v3" => :directory,
    "mlx_metal_v3/libmlx.dylib" => 50_621_104,
    "mlx_metal_v3/libmlxc.dylib" => 2_086_432,
    "mlx_metal_v3/libollama_xgrammar.dylib" => 5_192_592,
    "mlx_metal_v3/mlx.metallib" => 154_196_784,
    "mlx_metal_v4" => :directory,
    "mlx_metal_v4/libjaccl.dylib" => 2_520_784,
    "mlx_metal_v4/libmlx.dylib" => 22_066_064,
    "mlx_metal_v4/libmlxc.dylib" => 1_037_744,
    "mlx_metal_v4/libollama_xgrammar.dylib" => 2_489_552,
    "mlx_metal_v4/mlx.metallib" => 227_185_952,
    "ollama" => 95_103_264
  }

  def runtime, do: @runtime
  def pins, do: @recipe
  def files, do: @files

  def template?(%{"fence" => %{"runtime_boot_id" => nil}, "evidence_sha256" => nil} = id) do
    expected =
      id
      |> put_in(["fence", "runtime_boot_id"], "pending")
      |> Map.put("evidence_sha256", @recipe.recipe_sha256)

    id["revision_sha256"] == @recipe.revision_sha256 and Wire.validate(:identity, expected) == :ok
  end

  def template?(_), do: false

  def matches?(cfg, boot, identity) do
    with :ok <- Wire.validate(:identity, identity),
         ^boot <- identity["fence"]["runtime_boot_id"] do
      blank =
        identity |> put_in(["fence", "runtime_boot_id"], nil) |> Map.put("evidence_sha256", nil)

      blank === cfg.identity
    else
      _ -> false
    end
  end

  def valid?(identity, epoch, assignment) do
    is_map(identity) and Wire.validate(:assignment, assignment) == :ok and
      assignment["identity"] === identity and assignment["owner_epoch"] == epoch and
      assignment["max_request_bytes"] <= @recipe.max_input_bytes and
      assignment["max_response_bytes"] <= @recipe.max_response_bytes and
      assignment["max_output_tokens"] <= @recipe.max_output_tokens and
      (assignment["deadline_ms"] - System.system_time(:millisecond)) in 1..@recipe.deadline_ms
  end

  def digest?(s),
    do: is_binary(s) and byte_size(s) == 64 and Regex.match?(~r/\A[0-9a-f]{64}\z/, s)

  def hex(digest), do: Base.encode16(digest, case: :lower)
  def sha(bytes), do: hex(:crypto.hash(:sha256, bytes))
end
