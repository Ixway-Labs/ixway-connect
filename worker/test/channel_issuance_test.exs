defmodule IxwayWorker.ChannelIssuanceTest do
  use ExUnit.Case, async: true

  alias IxwayWorker.Channel
  alias Tether.Authority

  test "only prove this channel key for bounded requests before installation" do
    ca = Authority.new("isolated")
    installation = "ffca2876-96b9-4f49-82c5-1bf48352b92c"
    device = "feb725d4-486e-4b14-8ef1-8aa2cd555b5d"
    fingerprint = String.duplicate("4", 64)

    {:ok, channel} =
      Channel.start_link(
        host: {127, 0, 0, 1},
        port: 443,
        server: "test",
        server_sha256: String.duplicate("1", 64),
        root: ca.certificate,
        installation_id: installation,
        device_id: device,
        public_key_sha256: fingerprint,
        current?: fn _ -> false end
      )

    challenge = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    digest = String.duplicate("f", 64)
    {:ok, point} = Channel.public_key(channel)
    {:ok, signature} = Channel.certification(channel, challenge, digest)

    message =
      Enum.join(
        ["ixway.channel-proof.v1", installation, device, fingerprint, challenge, digest],
        "\n"
      )

    assert :crypto.verify(:ecdsa, :sha256, message, signature, [point, :secp256r1])

    refute :crypto.verify(
             :ecdsa,
             :sha256,
             "ixway.device-certification.v1\n" <> challenge <> "\n" <> digest,
             signature,
             [point, :secp256r1]
           )

    for {token, hash} <- [
          {nil, digest},
          {"short", digest},
          {String.duplicate("!", 43), digest},
          {challenge, String.upcase(digest)},
          {challenge, digest <> "0"},
          {challenge, nil}
        ] do
      assert {:error, :invalid_request} = Channel.certification(channel, token, hash)
    end

    leaf = Authority.certify(ca, "approved", point, :client, days: 1)
    assert {:ok, _} = Channel.install(channel, leaf)
    assert {:error, :invalid_state} = Channel.certification(channel, challenge, digest)
    assert :ok = Channel.close(channel)
    assert {:error, :unavailable} = Channel.certification(channel, challenge, digest)
  end
end
