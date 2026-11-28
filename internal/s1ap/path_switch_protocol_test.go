// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

// The expected bytes come from pycrate's complete 3GPP S1AP ASN.1 schema,
// independently of this repository's PER encoder and decoder. The generator
// also decodes each generated PDU and verifies every original abstract value.
type pathSwitchProtocolFixtures struct {
	Requests []struct {
		ENBID   uint32 `json:"enb_id"`
		Request string `json:"request"`
		DLList  string `json:"dl_list"`
	} `json:"requests"`
	Capabilities string `json:"capabilities"`
	Contexts     []struct {
		NCC  uint8  `json:"ncc"`
		NH   string `json:"nh"`
		Wire string `json:"wire"`
	} `json:"contexts"`
	KASME        string `json:"kasme"`
	StoredNH     string `json:"stored_nh"`
	StoredNCC    uint8  `json:"stored_ncc"`
	FreshNH      string `json:"fresh_nh"`
	FreshNCC     uint8  `json:"fresh_ncc"`
	FreshContext string `json:"fresh_context"`
	Ack          string `json:"ack"`
}

func loadPathSwitchProtocolFixtures(t *testing.T) pathSwitchProtocolFixtures {
	t.Helper()
	data, err := os.ReadFile("testdata/path_switch_protocol/fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures pathSwitchProtocolFixtures
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

func pathSwitchProtocolHex(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPathSwitchProtocolIndependentRequest(t *testing.T) {
	fixtures := loadPathSwitchProtocolFixtures(t)
	for _, fixture := range fixtures.Requests {
		t.Run(fmt.Sprintf("enb_id_%d", fixture.ENBID), func(t *testing.T) {
			packet, err := pdu.Decode(pathSwitchProtocolHex(t, fixture.Request))
			if err != nil {
				t.Fatal(err)
			}
			if packet.Type != pdu.PDUTypeInitiatingMessage || packet.ProcedureCode != pdu.ProcPathSwitchRequest || packet.Criticality != aper.CriticalityReject {
				t.Fatalf("incorrect decoded procedure: %+v", packet)
			}
			fields, err := pdu.DecodeProcedureIEContainer(packet.Value)
			if err != nil {
				t.Fatal(err)
			}
			req, err := parseX2PathSwitchRequest(fields)
			if err != nil {
				t.Fatal(err)
			}
			if req.MMEID != 2054 || req.ENBID != fixture.ENBID {
				t.Fatalf("incorrect decoded identifiers: MME=%d eNB=%d", req.MMEID, req.ENBID)
			}
			if req.TAI.MCC != "001" || req.TAI.MNC != "01" || req.TAI.TAC != 423 || req.ECGI.MCC != "001" || req.ECGI.MNC != "01" || req.ECGI.ECGI != 8128 {
				t.Fatalf("incorrect decoded location: TAI=%+v ECGI=%+v", req.TAI, req.ECGI)
			}
			if !bytes.Equal(req.Capabilities, pathSwitchProtocolHex(t, fixtures.Capabilities)) {
				t.Fatalf("incorrect security capabilities: %x", req.Capabilities)
			}
			if len(req.Bearers) != 3 {
				t.Fatalf("got %d bearers, want 3", len(req.Bearers))
			}
			for i, bearer := range req.Bearers {
				ebi := uint8(i + 5)
				if bearer.EBI != ebi || bearer.TEID != 0x11223300+uint32(ebi) || !bearer.IP.Equal(net.IPv4(198, 51, 100, 163)) {
					t.Fatalf("incorrect bearer %d: %+v", i, bearer)
				}
			}
		})
	}
}

func TestPathSwitchProtocolIndependentSecurityContext(t *testing.T) {
	fixtures := loadPathSwitchProtocolFixtures(t)
	for _, fixture := range fixtures.Contexts {
		t.Run(fmt.Sprintf("ncc_%d", fixture.NCC), func(t *testing.T) {
			got := encodeSecurityContextIE(pathSwitchProtocolHex(t, fixture.NH), fixture.NCC)
			want := pathSwitchProtocolHex(t, fixture.Wire)
			if !bytes.Equal(got, want) {
				t.Fatalf("SecurityContext differs from independent APER schema\ngot  %x\nwant %x", got, want)
			}
		})
	}
}

func TestPathSwitchProtocolIndependentFreshPairAndAck(t *testing.T) {
	fixtures := loadPathSwitchProtocolFixtures(t)
	freshNH, err := security.DeriveNH(pathSwitchProtocolHex(t, fixtures.KASME), pathSwitchProtocolHex(t, fixtures.StoredNH))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(freshNH, pathSwitchProtocolHex(t, fixtures.FreshNH)) {
		t.Fatalf("NH differs from independent HMAC vector: %x", freshNH)
	}
	freshNCC := (fixtures.StoredNCC + 1) % 8
	if freshNCC != fixtures.FreshNCC {
		t.Fatal("inconsistent synthetic NH/NCC fixture")
	}
	context := encodeSecurityContextIE(freshNH, freshNCC)
	if !bytes.Equal(context, pathSwitchProtocolHex(t, fixtures.FreshContext)) {
		t.Fatalf("fresh SecurityContext differs from independent APER vector: %x", context)
	}
	got := buildPathSwitchAck(2054, 7, context, 0, nil)
	want := pathSwitchProtocolHex(t, fixtures.Ack)
	if !bytes.Equal(got, want) {
		t.Fatalf("PathSwitchRequestAcknowledge differs from independent APER schema\ngot  %x\nwant %x", got, want)
	}
}
