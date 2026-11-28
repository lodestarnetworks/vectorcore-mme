// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"strings"
	"testing"
)

func TestNativeInventoryOwnershipAndSchema(t *testing.T) {
	peer, bind := "198.51.100.165:2123", "192.0.2.227:2123"
	payload := `{"schema":"lodestar.sgw.s11-inventory.v1","sgw":"198.51.100.165:2123","mme":"192.0.2.227","total":1,"sessions":[{"id":21,"subscriber_key":"abcdef012345abcdef012345","apn":"test-apn","sgw_teid":58,"mme_teid":89,"linked_ebi":5}]}`
	inv, err := decodeNativeInventory([]byte(payload), peer, bind)
	if err != nil {
		t.Fatal(err)
	}
	targets, err := validateInventory(inv, 1)
	if err != nil || len(targets) != 1 || targets[0].SGWTEID != 58 || targets[0].MMETEID != 89 || targets[0].EBI != 5 {
		t.Fatalf("unexpected targets: %+v, %v", targets, err)
	}
	for _, swap := range [][2]string{{"192.0.2.227", "192.0.2.226"}, {"198.51.100.165", "198.51.100.166"}, {`"total":1`, `"total":2`}, {`"mme_teid":89`, `"mme_teid":0`}, {`"linked_ebi":5`, `"linked_ebi":16`}, {`"sessions":`, `"extra":3,"sessions":`}, {"abcdef012345abcdef012345", "short"}} {
		if _, err := decodeNativeInventory([]byte(strings.Replace(payload, swap[0], swap[1], 1)), peer, bind); err == nil {
			t.Errorf("accepted %q", swap)
		}
	}
	for _, sessions := range []string{"null", "[]"} {
		raw := `{"schema":"lodestar.sgw.s11-inventory.v1","sgw":"198.51.100.165:2123","mme":"192.0.2.227","total":0,"sessions":` + sessions + `}`
		_, err := decodeNativeInventory([]byte(raw), peer, bind)
		if (err == nil) != (sessions == "[]") {
			t.Errorf("empty sessions %s: %v", sessions, err)
		}
	}
}

func TestOrdinaryIPv6InventoryPreservesDrainTargets(t *testing.T) {
	cases := []struct {
		pdn    int
		ip     any
		prefix any
		valid  bool
	}{
		{3, "fd00:1234::", 64, true}, {2, "2001:db8::c", 128, true}, {1, "fd00::1", 64, false}, {3, nil, 64, false}, {3, "::", 64, false}, {3, "::ffff:192.0.2.1", 64, false},
		{3, "fd00::1", nil, false}, {3, "fd00::1", 129, false}, {3, "fd00::1", "64", false}, {3, "fd00::1%lo", 64, false},
	}
	for _, tc := range cases {
		raw := mutateStrictInventoryBody(t, func(doc map[string]any) {
			s := doc["sessions"].([]any)[0].(map[string]any)
			s["pdn_type"] = tc.pdn
			s["ue_ipv6"] = tc.ip
			s["ipv6_prefix_length"] = tc.prefix
		})
		inventory, err := decodeInventory(raw)
		if !tc.valid && err == nil {
			t.Fatalf("malformed IPv6 accepted: %+v", tc)
		}
		if tc.valid {
			if err != nil {
				t.Fatal(err)
			}
			targets, err := validateInventory(inventory, 2)
			if err != nil || len(targets) != 1 || targets[0].SGWTEID != 0x12345678 || targets[0].EBI != 6 {
				t.Fatalf("wrong IPv6 PDN target %+v, %v", targets, err)
			}
		}
	}
}
