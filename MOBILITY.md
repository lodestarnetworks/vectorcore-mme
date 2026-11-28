# Mobility in Lodestar VectorCore-MME Patched

**A connected phone can hand over between two LTE radio sites served by the same MME, even when the sites use the MME to coordinate the move.** This branch implements that S1 handover for lab use. A phone that reaches a different MME still follows the existing re-registration path.

| Phone movement | Behaviour on this branch |
| --- | --- |
| Two sites hand the phone over directly using X2, under one MME | The existing Lodestar gateway checks apply. |
| Two sites use S1 to hand the phone over through one MME | Available with the opt-in lab setting below. |
| An idle phone asks a new MME to take over its existing registration using S10 | The MME requests a fresh registration. The transfer components are under development. |
| A connected phone crosses between MMEs during a call or an MME fails outright | This branch provides neither connected inter-MME handover nor automatic takeover after a failure. |

## Same-MME S1 handover

The target site must accept every bearer that the phone already has. The MME keeps track of the individual internet, IMS signalling and dedicated bearer tunnels. It updates each affected gateway session and releases the old radio connection only after the exact gateway replies confirm all requested bearers. A partial or late reply cannot declare the move successful. When the move fails after a gateway may already have switched its tunnel, the MME uses the existing Lodestar gateway recovery procedure. That can release radio access and retire a guaranteed-rate session. A failed handover can therefore interrupt a call. [Handover signalling](internal/s1ap/handover.go) and [gateway settlement](internal/s1ap/path_switch_transaction.go)

The current implementation covers intra-LTE moves between distinct, registered sites with two-digit mobile network codes, IPv4 radio tunnel endpoints and a target tracking area advertised during S1 setup. The target must accept the full bearer set without requiring a packet-forwarding tunnel. The IPv4 requirement applies to the radio tunnel address. A successful signalling exchange alone does not demonstrate handset IP or voice continuity.

If the source asks to release the phone before the target confirms arrival, the MME cancels the pending radio allocation and handles the source release. If the request arrives while the gateway changes are in progress, the handover already owns source release and finishes it after settlement. A cancelled allocation with a known target identifier can be retried after the target confirms its release. When cancellation precedes target allocation, the same phone can retry that same target after the radio association reconnects or the phone registers with a new MME context.

For an isolated lab using this branch, set the following field in the existing S1AP section. Omitting the field or setting it to `false` keeps the original admission policy.

```yaml
s1ap:
  s1_handover: true
```

## Moving an idle phone between MMEs

In a tracking-area update the new MME needs the phone's security state, subscriber policy and existing gateway sessions. The old and new MMEs also need to agree which one can page the phone and release those sessions.

This branch verifies the phone's protected location update before preparing an export and matches S10 replies to a configured peer and transaction. It records the packet gateway tunnel identifiers supplied during session creation and carries supported security and bearer details for one home-network default-bearer session. Missing endpoint evidence prevents export. For the idle move, the destination's gateway request changes the control endpoint without opening a radio tunnel. The destination waits for a matching gateway acceptance before responding to the phone and acknowledging the previous MME. [S10 exchange](internal/gtpv2/s10/exchange.go), [PDN data](internal/gtpv2/pdn_connection.go) and [tracking-area update](internal/s1ap/s10_tau.go)

**Subscriber transfer stays disabled.** The subscriber database can tell the old MME to cancel the registration while the new MME is still taking over. The old MME currently handles that instruction as a detach, which can remove sessions the new MME needs. Both MMEs need recoverable records of who owns the transfer, including after a lost reply or a restart. Carrying every internet and IMS session, dedicated bearer and applicable subscriber policy is also required for general service. For network testing, S10 peers need a protected transport path. [Current admission policy](internal/s1ap/access_mobility_policy.go) and [subscriber database cancellation handling](internal/diameter/s6a/clr.go)

## What the lab verified

- A synthetic handover passed through the ordinary S1 message dispatcher. An independent ASN.1 implementation generated the input and checked the output. Checks included the target request, source command, radio packet-sequence status relay and source release. [Wire exchange test](internal/s1ap/mobility_wire_test.go)
- With three bearers across two gateway sessions, accepting one gateway update left the source in place. The second exact acceptance completed the move. Tests also exercise partial target admission, cancellation and reset. [Handover tests](internal/s1ap/s1_handover_path_test.go)
- After a successful handover, the simulated phone went idle at the new site. A gateway notification during radio release was accepted. A late release from the old site caused no page. Completion at the new site produced one page in its tracking area. The same test delivered an early release request while one gateway was still updating and verified that it did not start a competing gateway release. [Handover and deferred paging regression](internal/s1ap/s1_handover_paging_test.go)
- Two MME processes and two simulated sites established four SCTP radio connections in a loopback lab. Separate tests covered the S10 peer exchange and the destination's handling of exact, wrong, rejected, missing and duplicate gateway replies. [S10 transport tests](internal/gtpv2/s10/transaction_test.go) and [destination gateway tests](internal/s1ap/inter_mme_gateway_result_test.go)
- In a separate compatibility test using the Lodestar gateway source, the serving gateway accepted an idle control-endpoint change for two APNs on one control tunnel without activating the radio path. Another test passed a Create Session response through the packet gateway, serving gateway and MME codecs and recovered both packet gateway tunnel identifiers and addresses.
- The branch includes the later serving fix that waits up to 500 milliseconds when an unrelated operation briefly owns the phone's context as downlink data arrives. The corresponding deployment-specific source reproduced the serving binary with SHA-256 `7489005ca2dd692fd4a9ffa707b2e4d8638f56cb44481f9563c0499cfd52f5b2`. [Paging regression tests](internal/s1ap/ddn_ingress_busy_test.go)

The repository test suite passed under Go’s race detector. Both command-line programs built, and the candidate accepted the example configuration.

The next field check for S1 is a real handset handover between two lab radios with continuous data, an ordinary VoLTE call and paging after the phone returns to idle. Inter-MME qualification also needs two MMEs and a subscriber database, with the old MME receiving cancellation during a move and with lost acknowledgements or restarts on either side.
