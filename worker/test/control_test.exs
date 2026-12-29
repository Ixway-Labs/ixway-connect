defmodule IxwayWorker.ControlTest do
  use ExUnit.Case, async: true

  alias IxwayWorker.Control.{Frame, Session}
  alias Tether.Authority

  @id "ffca2876-96b9-4f49-82c5-1bf48352b92c"
  @device "feb725d4-486e-4b14-8ef1-8aa2cd555b5d"
  @key String.duplicate("2", 64)
  @digest String.duplicate("a", 64)

  defp frame(body), do: <<byte_size(body)::32, body::binary>>
  defp encode(bytes), do: Base.url_encode64(bytes, padding: false)
  defp packet(body), do: ~s({"id":"#{@id}","v":1,"op":"hello","body":#{body}})

  test "closed framing, no concatenation, no duplicate keys or unbounded numbers" do
    data = frame(packet(~s({"runtime":null})))

    for n <- 0..(byte_size(data) - 1) do
      assert :more = Frame.take(binary_part(data, 0, n))
    end

    assert {:ok, %{"body" => %{"runtime" => nil}}} = Frame.take(data)

    for invalid <- [
          <<0::32>>,
          <<65_537::32>>,
          data <> data,
          frame(packet("[]")),
          frame(packet(~s({"key":1,"key":2}))),
          frame(packet(~s({"key":1.0}))),
          frame(packet(~s({"key":-1}))),
          frame(packet(~s({"n":9007199254740992}))),
          frame(packet(~s({"a": {"value":1,"value":2}}))),
          frame(
            packet(
              ~s({"nested":) <>
                String.duplicate("[", 13) <> "1" <> String.duplicate("]", 13) <> "}"
            )
          ),
          frame(packet("{}") |> String.replace(@id, String.upcase(@id))),
          frame(packet("{}") |> String.replace(~s("v":1), ~s("v":1,"other":1))),
          frame(packet("{}") |> String.replace(~s("v":1), ~s("v":2)))
        ] do
      assert :error = Frame.take(invalid)
    end

    <<n::32, encoded::binary-size(n)>> = Frame.reply(@id, false, %{})
    assert JSON.decode!(encoded) == %{"id" => @id, "v" => 1, "ok" => false, "body" => %{}}
  end

  defp config(ca) do
    %{
      "device_id" => @device,
      "installation_id" => @id,
      "public_key_sha256" => @key,
      "root" => encode(ca.certificate),
      "ip" => [127, 0, 0, 1],
      "port" => 443,
      "server" => "test.invalid",
      "server_sha256" => @digest
    }
  end

  defp ready() do
    state = Session.new()

    {:ok, %{"runtime" => false, "version" => 1, "enrollment" => true}, next} =
      Session.handle(state, "hello", %{})

    next
  end

  test "only the approved typed preparation can produce a public key" do
    valid = config(Authority.new("test"))
    fresh = Session.new()
    assert :error = Session.handle(fresh, "prepare", valid)
    assert :error = Session.handle(fresh, "hello", %{"extra" => false})
    s = ready()
    assert :error = Session.handle(s, "hello", %{})

    for changes <- [
          %{"root" => "bad!"},
          %{"server" => "http://localhost"},
          %{"ip" => [256, 0, 0, 1]},
          %{"device_id" => "unknown"},
          %{"public_key_sha256" => "invalid"},
          %{"port" => 0},
          %{"path" => "/tmp"},
          %{"controller" => "other"},
          %{"worker" => true}
        ] do
      assert :error = Session.handle(s, "prepare", Map.merge(valid, changes))
    end

    refute Session.open?(%{s | deadline: System.monotonic_time(:millisecond) - 1})
    assert :ok = Session.close(s)
  end

  defp issued() do
    ca = Authority.new("dedicated channel issuer")
    {:ok, %{"point" => encoded}, s} = Session.handle(ready(), "prepare", config(ca))
    point = Base.url_decode64!(encoded, padding: false)
    token = encode(:crypto.strong_rand_bytes(32))
    request = %{"challenge" => token, "request_sha256" => @digest}
    assert :error = Session.handle(s, "install", %{"certificate" => encoded})
    {:ok, %{"signature" => signature}, s} = Session.handle(s, "certification", request)
    message = Enum.join(["ixway.channel-proof.v1", @id, @device, @key, token, @digest], "\n")

    assert :crypto.verify(
             :ecdsa,
             :sha256,
             message,
             Base.url_decode64!(signature, padding: false),
             [point, :secp256r1]
           )

    assert {:ok, _, _} = Session.handle(s, "certification", request)
    assert :error = Session.handle(s, "certification", %{request | "request_sha256" => @key})
    leaf = Authority.certify(ca, "channel-test", point, :client, days: 1)
    digest = Authority.fingerprint(leaf)

    {:ok, %{"channel_sha256" => ^digest}, issued} =
      Session.handle(s, "install", %{"certificate" => encode(leaf)})

    assert :error = Session.handle(issued, "certification", request)
    assert :error = Session.handle(issued, "install", %{"certificate" => encode(leaf)})

    receipt = %{
      "schema_version" => 1,
      "scopes" => ["inventory:write", "desired:read"],
      "channel_sha256" => digest,
      "public_key_sha256" => @key,
      "expires_at_ms" => System.system_time(:millisecond) + 60_000,
      "fence" => %{
        "installation_id" => @id,
        "device_id" => @device,
        "device_boot_id" => @id,
        "session_generation" => 1,
        "enrollment_generation" => 1,
        "desired_generation" => 0,
        "runtime_id" => nil,
        "runtime_boot_id" => nil
      }
    }

    {issued, receipt}
  end

  test "an installed certificate requires its exact unexpired session and fingerprint" do
    {issued, receipt} = issued()

    for change <- [
          %{"channel_sha256" => @digest},
          %{"public_key_sha256" => @digest},
          %{"expires_at_ms" => 1},
          %{"expires_at_ms" => System.system_time(:millisecond) + 1_000_000},
          %{"fence" => Map.put(receipt["fence"], "device_id", @id)},
          %{"scopes" => ["*"]}
        ] do
      assert :error =
               Session.handle(issued, "session", %{"receipt" => Map.merge(receipt, change)})
    end

    assert :ok = Session.close(issued)
    assert :error = Session.handle(issued, "session", %{"receipt" => receipt})
  end

  test "commissioning never dials, starts an engine or accepts an execution command" do
    {issued, receipt} = issued()

    {:ok, %{"current" => true, "runtime" => false}, s} =
      Session.handle(issued, "session", %{"receipt" => receipt})

    refute inspect(s) =~ @key
    assert {:ok, %{"runtime" => false}, _} = Session.handle(s, "status", %{})

    for op <-
          ~w(hello prepare inventory bind sample resume apply load preview command doctor request) do
      assert :error = Session.handle(s, op, %{})
    end

    assert :error = Session.handle(s, "pause", %{"retry" => true})

    for op <- ~w(pause drain) do
      assert {:ok, empty, _} = Session.handle(s, op, %{})
      assert empty == %{}
    end

    assert :stop = Session.handle(s, "stop", %{})
    assert :ok = Session.close(s)
    refute Session.open?(s)
  end
end
