# Lodestar VectorCore-MME Patched compared with stock VectorCore

This compares the tagged `lodestar-runtime-20261128` snapshot from Lodestar’s 4G network with stock VectorCore MME at commit `04d436e`. The upstream commit is a comparison point. The historical fork point is unknown. The examples come from the source code and regression tests. [Stock source used for the comparison](https://github.com/vectorcore-mobile/vectorcore-mme/tree/04d436ed1589b0f0882e6a061a025a752d87376f)

The mobility feature branch adds optional S1 handover and includes the subsequent paging fix for a busy phone context. The two lists below describe the tagged release. [Current feature-branch capabilities and limits](MOBILITY.md)

## What Lodestar VectorCore-MME Patched does better

- **Wakes a phone when data arrives just as it goes idle.** Stock can still see the phone as connected, acknowledge the gateway’s notification and skip the wake-up. Lodestar remembers the notification and asks the radio site to wake the phone when the old connection closes. If the radio site reports that it has finished closing the connection while the MME is still handling the notification, the MME can wait up to three seconds to finish the two jobs in order. [Paging code](internal/s1ap/ddn.go) and [timing tests](internal/s1ap/release_complete_ddn_wait_test.go)
- **Checks the internet and voice connections during a direct handover.** When two radio sites hand a phone directly from one to the other under the same MME (X2), stock sends one gateway update. If internet access and 4G voice signalling use separate gateway sessions, Lodestar checks the reply for each required update before confirming the move. One successful internet update cannot mark both sessions as moved. [Handover code](internal/s1ap/path_switch_transaction.go) and [multi-session tests](internal/s1ap/path_switch_transaction_test.go)
- **Gives an out-of-sync SIM a chance to register.** Stock rejects the registration attempt when the SIM reports its authentication counter is out of step. Lodestar asks the home subscriber server to verify the SIM’s resynchronisation data and, if that succeeds, issues one fresh challenge. The SIM must still pass authentication. [SIM authentication handling](internal/s1ap/authentication_failure.go)
- **Recognises a retried outgoing text.** If the same phone resubmits the same SMS transaction within two minutes, Lodestar can reuse the earlier result. That reduces the chance of forwarding a second copy to the SMS network. [Outgoing SMS retry handling](internal/sms/mo_replay.go)

Lodestar also gives operators more control over which gateway a radio site or subscriber uses and which home SIMs can use IPv6 for voice signalling. For planned maintenance, a production build can require proof that the gateways have cleared old sessions before the MME starts. Operators can also inspect live session consistency. [Gateway rules](internal/config/site_gateway.go), [IMS address policy](internal/s1ap/pdn_address_policy.go), [restart checks](cmd/mme/drain_attestation.go) and [diagnostics](internal/api/runtime_invariants.go)

## What stock VectorCore can do that this Lodestar release cannot

- **Coordinate a handover through the MME.** Stock has an S1 handover path between radio sites served by the same MME. Lodestar disables this path. Its direct site-to-site handover (X2) remains available when both sites use the same MME. [Lodestar mobility policy](internal/s1ap/access_mobility_policy.go)
- **Pick up an idle phone’s existing registration from another MME.** When the phone updates its location, stock can ask its previous MME for its registration details if that MME is reachable. Lodestar asks the phone to register again. [Tracking-area update handling](internal/s1ap/s10_tau.go)
- **Fall back to 2G or 3G for ordinary voice calls.** With a compatible legacy mobile switching centre and radio network, stock can enable this via the SGs interface. Lodestar disables SGs in this release. Voice over LTE uses a separate system called IMS. [Lodestar startup checks](cmd/mme/main.go)
- **Issue a new temporary identity during a routine location update.** Stock can rotate the phone’s temporary network identifier (GUTI) when it updates its tracking area under the same MME. Lodestar disables rotation for that particular update. [Lodestar startup checks](cmd/mme/main.go)
- **Give the SMS network more information about incoming texts.** Stock can report when a phone becomes reachable again or has space for messages, helping the SMS network decide when to retry. It can also give more detail about why a delivery failed. Lodestar lacks those particular reports. [Stock availability notifications](https://github.com/vectorcore-mobile/vectorcore-mme/blob/04d436ed1589b0f0882e6a061a025a752d87376f/internal/diameter/s6a/nor.go) and [stock delivery outcomes](https://github.com/vectorcore-mobile/vectorcore-mme/blob/04d436ed1589b0f0882e6a061a025a752d87376f/internal/diameter/sgd/mt_outcome.go)

## Inspect the changes

The tagged comparison covers non-test Go sources under `cmd/mme`, `cmd/s11-drain` and `internal`, plus `go.mod` and `go.sum`. Across those paths, the Lodestar snapshot adds 45 files, changes 92 and omits three present upstream. Another 70 are byte-identical. [Compare the runtime source on GitHub](https://github.com/lodestarnetworks/vectorcore-mme/compare/upstream-runtime-04d436e...lodestar-runtime-20261128)

For a full release comparison including tests, documentation, packaging and web assets, run the following from a checkout of the Lodestar release. The path filter omits vendored frontend dependencies. Remove `--stat` to read the patch. The public test suite uses synthetic identifiers and omits tests that depend on operational captures.

```sh
git fetch --no-tags https://github.com/vectorcore-mobile/vectorcore-mme.git 04d436ed1589b0f0882e6a061a025a752d87376f
git diff --stat 04d436ed1589b0f0882e6a061a025a752d87376f HEAD -- . ':(exclude)web/node_modules/**'
```
