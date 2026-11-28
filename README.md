# Lodestar Networks VectorCore MME

This is the patched VectorCore Mobility Management Entity used on Lodestar’s 4G network. The 28 November 2026 snapshot includes the fix for a Downlink Data Notification that arrives while the eNodeB is releasing the handset’s S1 connection. The MME retains the notification and pages the handset after release completes. If the eNodeB sends Release Complete while the notification is still being processed, the MME waits up to three seconds for that handset’s operation to finish.

The operator comparison covers paging, handover, authentication, gateway selection, restart handling and SMS. It also identifies features disabled in this build. [Read the comparison](COMPARISON.md) or [browse the backend changes on GitHub](https://github.com/lodestarnetworks/vectorcore-mme/compare/upstream-runtime-04d436e...lodestar-runtime-20261128).

## Build and check

Use Linux, Go 1.26.10 and a C compiler for SQLite. The dashboard assets are included. The Go module retains its original import path so the internal packages build together. From the repository root, run the following commands.

```sh
mkdir -p bin
CGO_ENABLED=1 go build -mod=readonly -trimpath -buildvcs=false -o bin/mme ./cmd/mme
CGO_ENABLED=1 go build -mod=readonly -trimpath -buildvcs=false -o bin/s11-drain ./cmd/s11-drain
bin/mme -v
bin/mme -check-config -c config/mme.lab.yaml
CGO_ENABLED=1 go test -race ./...
```

The example uses test PLMN 001/01, loopback peers and in-memory storage. The configuration check exits before opening network listeners. An operating EPC needs its own HSS, gateways, eNodeB and configuration. MME logs can contain subscriber identities and authentication material and require restricted access.

`s11-drain` is an offline maintenance tool. Its execution mode deletes gateway sessions. Building the helper and checking the example configuration do not run a drain.

## Release provenance

The deployment-specific build was reproduced byte for byte against the executable running on 28 November 2026. Its SHA-256 was `b3a28b2ebcfc3e324952b1fb28390d4014b2b7be9bfc2a58a3c2ad1640af8556`. This public tree uses generic examples and omits deployment-specific linker settings, subscriber records, operational captures and private configuration. The drain helper defaults to a loopback bind address in this distribution. A default build reports `VectorCore-MME dev` and produces its own binary hash. Build-time drain attestation requires operator-supplied pins.

The six embedded dashboard assets match the upstream UI revision listed below. A clean build with Node.js 24.22.3 and npm 10.9.2 reproduced all six files. To rebuild the dashboard, run `npm ci` and `npm run build` in `web/` before building the Go binary. The MME sources retain the Apache 2.0 license. [Upstream UI revision](https://github.com/vectorcore-mobile/vectorcore-mme/tree/9cf823f2c5e0614f78a638eb36ba94551f9a8066/web) | [License](LICENSE) | [Frontend notices](web/THIRD_PARTY_NOTICES.txt)
