# Lodestar VectorCore-MME Patched

**Lodestar VectorCore-MME Patched** is Lodestar Networks’ version of the [VectorCore MME](https://github.com/vectorcore-mobile/vectorcore-mme). The MME (Mobility Management Entity) is the part of a 4G network that registers phones, asks the radio sites to wake them when data is waiting, and helps them move between sites.

On this feature branch, two LTE radio sites served by the same MME can use S1 handover in a lab with `s1ap.s1_handover` enabled. Idle registration transfer between MMEs still asks the phone to register again. [Mobility implementation and test results](MOBILITY.md)

The tagged 28 November 2026 release fixes a case where a phone could miss a wake-up. If data arrives just as its radio connection is closing, Lodestar remembers that data is waiting and pages the phone once the connection closes. It also checks each required gateway update during a direct handover between sites. This matters when a phone has separate connections for internet access and 4G calling.

Stock VectorCore supports some options the tagged release disables, including handovers coordinated through the MME and fallback to a compatible 2G or 3G voice network. [Read the plain-English comparison](COMPARISON.md) or [inspect the backend changes](https://github.com/lodestarnetworks/vectorcore-mme/compare/upstream-runtime-04d436e...lodestar-runtime-20261128).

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

The tagged deployment-specific build was reproduced byte for byte against the executable serving at the time of publication on 28 November 2026. Its SHA-256 was `b3a28b2ebcfc3e324952b1fb28390d4014b2b7be9bfc2a58a3c2ad1640af8556`. This public tree uses generic examples and omits deployment-specific linker settings, subscriber records, operational captures and private configuration. The drain helper defaults to a loopback bind address in this distribution. A default build reports `VectorCore-MME dev` and produces its own binary hash. Build-time drain attestation requires operator-supplied pins.

The six embedded dashboard assets match the upstream UI revision listed below. A clean build with Node.js 24.22.3 and npm 10.9.2 reproduced all six files. To rebuild the dashboard, run `npm ci` and `npm run build` in `web/` before building the Go binary. The MME sources retain the Apache 2.0 license. [Upstream UI revision](https://github.com/vectorcore-mobile/vectorcore-mme/tree/9cf823f2c5e0614f78a638eb36ba94551f9a8066/web) | [License](LICENSE) | [Frontend notices](web/THIRD_PARTY_NOTICES.txt)
