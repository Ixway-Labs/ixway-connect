# Optional worker dependencies

The native access service uses the Swift runtime and Apple system frameworks.
The separate, opt-in worker includes the following components. Their licenses
apply to the respective dependencies.

| Source | License | Included code and changes |
| --- | --- | --- |
| [Tether](https://github.com/loopyard/tether/tree/ce6148566fb55f2ea044ab97eb9e588b6dcf048e) | [MIT](Tether.LICENSE) | Pinned Git revision, compiled as an OTP application |
| [telemetry 1.4.3](https://hex.pm/packages/telemetry/1.4.3) | [Apache 2.0](Apache-2.0.txt), [notice](telemetry.NOTICE) | Tether dependency |
| [Elixir 1.20.5](https://github.com/elixir-lang/elixir/tree/v1.20.5) | [Apache 2.0](Apache-2.0.txt) | Elixir runtime, Logger and IEx modules. Debug line metadata removed from the packaged parser. |
| [Erlang/OTP 29.2.1](https://github.com/erlang/otp/tree/OTP-29.2.1) | [Apache 2.0](Apache-2.0.txt) and notices below | Interpreter and selected OTP applications, compiled without JIT |
| [OpenSSL 4.1.1](https://github.com/openssl/openssl/tree/openssl-4.1.1) | [Apache 2.0](Apache-2.0.txt) | Static libcrypto linked into the OTP crypto module |

Elixir © 2021 The Elixir Team and © 2012 Plataformatec.
Erlang/OTP © Ericsson AB and contributors.
OpenSSL © 1998–2026 The OpenSSL Project Authors and
© 1995–1998 Eric A. Young, Tim J. Hudson.

OTP includes third-party material. See the notices for
[PCRE2](PCRE2.LICENCE), [Zstandard](Zstandard.LICENSE), [zlib](zlib.LICENSE),
[Ryu](Ryu.LICENSE) (© 2018 Ulf Adams, © 2021 Thomas Depierre, © 2025 Ericsson AB),
[Unicode data](Unicode-3.0.txt) (© 2025 Unicode®, Inc.) and the
[public_key ASN.1 modules](public_key.NOTICE).

Reconcile these notices with the exact release contents whenever changing
the dependency lock, runtime build flags, included modules or native libraries.
