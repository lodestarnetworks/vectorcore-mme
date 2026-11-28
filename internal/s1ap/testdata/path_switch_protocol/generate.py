#!/usr/bin/env python3
"""Regenerate independent S1AP APER fixtures with pycrate's 3GPP schema.

Requires pycrate only during regeneration. Go tests read fixtures.json and do
not require Python. All identities and keys below are synthetic test values.
"""

import hashlib
import hmac
import importlib.metadata
import json
from pathlib import Path

from pycrate_asn1dir import S1AP


def encoded(obj, value):
    obj.set_val(value)
    wire = obj.to_aper()
    obj.from_aper(wire)
    assert obj.get_val() == value
    return wire.hex()


def ie(identity, criticality, typename, value):
    return {"id": identity, "criticality": criticality, "value": (typename, value)}


def message(kind, typename, ies):
    return encoded(
        S1AP.S1AP_PDU_Descriptions.S1AP_PDU,
        (kind, {"procedureCode": 3, "criticality": "reject",
                "value": (typename, {"protocolIEs": ies})}),
    )


# Use the unambiguous two-digit test PLMN. This fixture validates APER and
# mobility IEs without changing the repository's existing three-digit PLMN
# compatibility convention, which is shared with S1 Setup and admission.
plmn = bytes.fromhex("00f110")  # MCC 001, two-digit MNC 01
caps = {"encryptionAlgorithms": (0xC000, 16),
        "integrityProtectionAlgorithms": (0xC000, 16)}
cap_wire = encoded(S1AP.S1AP_IEs.UESecurityCapabilities, caps)
requests = []
for enb_id in (0, 7, 0x123456):
    bearers = []
    for ebi in (5, 6, 7):
        bearers.append(ie(23, "reject", "E-RABToBeSwitchedDLItem", {
            "e-RAB-ID": ebi,
            "transportLayerAddress": (int.from_bytes(bytes([198, 51, 100, 163]), "big"), 32),
            "gTP-TEID": (0x11223300 + ebi).to_bytes(4, "big"),
        }))
    fields = [
        ie(8, "reject", "ENB-UE-S1AP-ID", enb_id),
        ie(22, "reject", "E-RABToBeSwitchedDLList", bearers),
        ie(88, "reject", "MME-UE-S1AP-ID", 2054),
        ie(100, "ignore", "EUTRAN-CGI", {"pLMNidentity": plmn, "cell-ID": (8128, 28)}),
        ie(67, "ignore", "TAI", {"pLMNidentity": plmn, "tAC": (423).to_bytes(2, "big")}),
        ie(107, "ignore", "UESecurityCapabilities", caps),
    ]
    requests.append({
        "enb_id": enb_id,
        "request": message("initiatingMessage", "PathSwitchRequest", fields),
        "dl_list": encoded(S1AP.S1AP_PDU_Contents.E_RABToBeSwitchedDLList, bearers),
    })

contexts = []
for ncc in range(8):
    nh = bytes(range(32))
    value = {"nextHopChainingCount": ncc, "nextHopParameter": (int.from_bytes(nh, "big"), 256)}
    contexts.append({"ncc": ncc, "nh": nh.hex(),
                     "wire": encoded(S1AP.S1AP_IEs.SecurityContext, value)})

# TS 33.401 A.4: FC=0x12, sync-input=stored NH, L0=32, keyed by KASME.
# Annex A.5's FC=0x13 is for KeNB* and must not be used for NH.
kasme = bytes(32)
stored_nh = bytes([0xAB]) * 32
fresh_nh = hmac.new(kasme, b"\x12" + stored_nh + b"\x00\x20", hashlib.sha256).digest()
fresh_context = {"nextHopChainingCount": 2, "nextHopParameter": (int.from_bytes(fresh_nh, "big"), 256)}
ack = message("successfulOutcome", "PathSwitchRequestAcknowledge", [
    ie(0, "ignore", "MME-UE-S1AP-ID", 2054),
    ie(8, "ignore", "ENB-UE-S1AP-ID", 7),
    ie(40, "reject", "SecurityContext", fresh_context),
])
result = {
    "generator": "pycrate " + importlib.metadata.version("pycrate") + " S1AP schema; stdlib HMAC-SHA256",
    "requests": requests,
    "capabilities": cap_wire,
    "contexts": contexts,
    "kasme": kasme.hex(),
    "stored_nh": stored_nh.hex(),
    "stored_ncc": 1,
    "fresh_nh": fresh_nh.hex(),
    "fresh_ncc": 2,
    "fresh_context": encoded(S1AP.S1AP_IEs.SecurityContext, fresh_context),
    "ack": ack,
}
Path(__file__).with_name("fixtures.json").write_text(json.dumps(result, indent=2) + "\n")
