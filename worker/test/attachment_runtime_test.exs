defmodule IxwayWorker.RuntimeIntegrityTest do
  use ExUnit.Case, async: true
  alias IxwayWorker.Attachment.{Files, Recipe}

  test "the ordered manifest detects equal-size edits to regular payloads" do
    root = Path.join(["_build", "integrity-" <> Base.url_encode64(:crypto.strong_rand_bytes(12))])
    File.mkdir!(root)
    on_exit(fn -> File.rm_rf!(root) end)
    paths = Enum.sort(for {name, bytes} <- Recipe.runtime(), is_integer(bytes), do: name)
    assert length(paths) == 45
    assert map_size(Recipe.runtime()) == 57
    assert Recipe.digest?(Recipe.pins().runtime_tree_sha256)
    refute Enum.any?(paths, &String.contains?(&1, "._"))

    for name <- paths do
      file = Path.join(root, name)
      File.mkdir_p!(Path.dirname(file))
      File.write!(file, "original")
    end

    expected = Recipe.sha(Enum.map(paths, &[Recipe.sha("original"), "  ", &1, "\n"]))
    assert Files.runtime_digest(root) == expected

    for name <- ["libllama-common.1.2.0.dylib", "mlx_metal_v3/mlx.metallib", "ollama"] do
      file = Path.join(root, name)
      File.write!(file, "modified")
      refute Files.runtime_digest(root) == expected
      File.write!(file, "original")
      assert Files.runtime_digest(root) == expected
    end
  end
end
