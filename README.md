# Ixway Connect

> [!WARNING]
> **Experimental. Do not use with production accounts, real prompts or sensitive data.**
> Interfaces and storage formats can change. There is no supported installer or
> qualified inference worker yet.

Ixway Connect is a Mac app for using an [Ixway gateway](https://github.com/Ixway-Labs/ixway)
from your development tools. Personal access is independent of hardware sharing.

The optional worker is a separate, opt-in process. Only offer a machine for
authorized test work. The machine running a turn can see its input. Pairing a
device does not give it access to any project's traffic.

## License

Ixway Connect is licensed under the [GNU Affero General Public License, version 3 only](LICENSE)
(`AGPL-3.0-only`). Third-party components retain their respective licenses.

## Development

Use an isolated test account, a disposable home and synthetic requests.
Keep credentials, personal tool settings, keys, signed artifacts and application
data out of source control and issue reports.

Connect has its own version and release process. A release custodian must verify
the source pair, compatibility tests, dependency inventory, signatures,
notarization and rollback policy before a build is eligible for distribution.
