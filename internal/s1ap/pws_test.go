// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"encoding/hex"
	"testing"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/sbcap"
)

func TestPWSConcurrentWarningIsTypedAndReencoded(t *testing.T) {
	message, err := encodePWSIdentity([2]byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	serial, err := encodePWSIdentity([2]byte{3, 4})
	if err != nil {
		t.Fatal(err)
	}
	repetition := encodePWSInteger(1, 0, 4096)
	broadcasts := encodePWSInteger(1, 0, 65535)
	concurrent := []byte{0} // zero value bits carried as open-type padding.
	raw := sbcap.BuildInitiatingMessage(sbcap.ProcedureWriteReplaceWarning, aper.CriticalityReject, []sbcap.ProtocolIE{
		{ID: sbcap.IEMessageIdentifier, Criticality: aper.CriticalityReject, Value: message},
		{ID: sbcap.IESerialNumber, Criticality: aper.CriticalityReject, Value: serial},
		{ID: sbcap.IERepetitionPeriod, Criticality: aper.CriticalityReject, Value: repetition},
		{ID: sbcap.IENumberOfBroadcastsRequested, Criticality: aper.CriticalityReject, Value: broadcasts},
		{ID: sbcap.IEConcurrentWarningMessageIndicator, Criticality: aper.CriticalityReject, Value: concurrent},
	})
	p, err := sbcap.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	req, err := sbcap.DecodeWriteReplaceWarningRequest(p)
	if err != nil || !req.ConcurrentWarning {
		t.Fatalf("decode: %#v %v", req, err)
	}
	encoded, err := (&Server{}).buildPWSRequest(sbcap.ProcedureWriteReplaceWarning, req)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := pdu.Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	ies, err := pdu.DecodeIEContainer(s1.Value)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, ie := range ies {
		if ie.ID == ieConcurrentWarningIndicator {
			found = true
			if len(ie.Value) != 1 || ie.Value[0] != 0 {
				t.Fatalf("concurrent indicator wire form = %x", ie.Value)
			}
		}
	}
	if !found {
		t.Fatal("S1AP concurrent indicator missing")
	}
}

func TestPWSResponseAggregatesMultipleENBAreas(t *testing.T) {
	messageID, serial := [2]byte{0x11, 0x1c}, [2]byte{0x70, 0}
	firstRemote, secondRemote := "192.0.2.1:36422", "192.0.2.2:36422"
	var indications [][]byte
	s := &Server{pwsTransactionBases: make(map[string]struct{}), pwsIndication: func(_ string, b []byte) { indications = append(indications, append([]byte(nil), b...)) }}
	tx := &pwsTransaction{baseKey: pwsResponseKey(sbcap.ProcedureWriteReplaceWarning, messageID, serial), peer: "cbc-a", procedure: sbcap.ProcedureWriteReplaceWarning, messageID: messageID, serial: serial, pending: map[string]struct{}{pwsAssociationTargetKey(pagingTarget{Remote: firstRemote}): {}, pwsAssociationTargetKey(pagingTarget{Remote: secondRemote}): {}}}
	s.pwsTransactionBases[tx.baseKey] = struct{}{}
	s.pwsTransactions.Store(tx.baseKey, tx)
	response := func(cell uint32) []pdu.ProtocolIE {
		area, err := sbcap.EncodeS1CompletedAreaList(sbcap.AreaList{Kind: sbcap.AreaCells, Cells: []sbcap.AreaCell{{ECGI: sbcap.EUTRANCGI{PLMN: [3]byte{0, 0xf1, 0x10}, Cell: cell}}}})
		if err != nil {
			t.Fatal(err)
		}
		return []pdu.ProtocolIE{{ID: ieMessageIdentifier, Value: mustPWSIdentity(t, messageID)}, {ID: ieSerialNumber, Value: mustPWSIdentity(t, serial)}, {ID: 120, Value: area}}
	}
	s.handlePWSResponse(firstRemote, pdu.ProcWriteReplaceWarning, response(1))
	if len(indications) != 0 {
		t.Fatal("transaction completed before every selected eNB replied")
	}
	s.handlePWSResponse(secondRemote, pdu.ProcWriteReplaceWarning, response(2))
	if len(indications) != 1 {
		t.Fatalf("indications=%d", len(indications))
	}
	p, err := sbcap.Decode(indications[0])
	if err != nil {
		t.Fatal(err)
	}
	container, err := sbcap.DecodeIEContainer(p.Value)
	if err != nil {
		t.Fatal(err)
	}
	for _, ie := range container {
		if ie.ID == sbcap.IEBroadcastScheduledAreaList {
			area, err := sbcap.DecodeCompletedAreaList(ie.Value)
			if err != nil || len(area.Cells) != 2 {
				t.Fatalf("aggregated area=%+v err=%v", area, err)
			}
			return
		}
	}
	t.Fatal("aggregated indication omitted area list")
}

func TestKillResponseAreaAndEmptyAreaMapping(t *testing.T) {
	remote := "192.0.2.10:36422"
	global := ies.GlobalENBID{MCC: "001", MNC: "01", ENB: ies.ENBID{Type: ies.ENBIDTypeMacro, Value: 0x12345}}
	messageID, serial := [2]byte{0x11, 0x1c}, [2]byte{0x70, 0}
	newServer := func() (*Server, *pwsTransaction, *[][]byte) {
		indications := make([][]byte, 0, 1)
		s := &Server{pwsTransactionBases: make(map[string]struct{}), pwsIndication: func(_ string, b []byte) { indications = append(indications, append([]byte(nil), b...)) }}
		s.enbs.Store(remote, &ENBContext{RemoteAddr: remote, GlobalENBID: global, SetupComplete: true})
		tx := &pwsTransaction{baseKey: pwsResponseKey(sbcap.ProcedureStopWarning, messageID, serial), peer: "cbc-a", procedure: sbcap.ProcedureStopWarning, messageID: messageID, serial: serial, pending: map[string]struct{}{pwsAssociationTargetKey(pagingTarget{Remote: remote}): {}}}
		s.pwsTransactionBases[tx.baseKey] = struct{}{}
		s.pwsTransactions.Store(tx.baseKey, tx)
		return s, tx, &indications
	}

	t.Run("cancelled-area", func(t *testing.T) {
		s, _, indications := newServer()
		broadcasts := uint16(3)
		s1Area, err := sbcap.EncodeS1CancelledAreaList(sbcap.AreaList{Kind: sbcap.AreaCells, Cells: []sbcap.AreaCell{{ECGI: sbcap.EUTRANCGI{PLMN: [3]byte{0, 0xf1, 0x10}, Cell: 4}, Broadcasts: &broadcasts}}})
		if err != nil {
			t.Fatal(err)
		}
		s.handlePWSResponse(remote, pdu.ProcKill, []pdu.ProtocolIE{{ID: ieMessageIdentifier, Value: mustPWSIdentity(t, messageID)}, {ID: ieSerialNumber, Value: mustPWSIdentity(t, serial)}, {ID: 141, Value: s1Area}})
		if len(*indications) != 1 {
			t.Fatalf("indications=%d", len(*indications))
		}
		assertStopIndicationArea(t, (*indications)[0], true, false)
	})

	t.Run("empty-area", func(t *testing.T) {
		s, _, indications := newServer()
		s.handlePWSResponse(remote, pdu.ProcKill, []pdu.ProtocolIE{{ID: ieMessageIdentifier, Value: mustPWSIdentity(t, messageID)}, {ID: ieSerialNumber, Value: mustPWSIdentity(t, serial)}})
		if len(*indications) != 1 {
			t.Fatalf("indications=%d", len(*indications))
		}
		assertStopIndicationArea(t, (*indications)[0], false, true)
	})
}

func assertStopIndicationArea(t *testing.T, wire []byte, wantCancelled, wantEmpty bool) {
	t.Helper()
	p, err := sbcap.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	container, err := sbcap.DecodeIEContainer(p.Value)
	if err != nil {
		t.Fatal(err)
	}
	var cancelled, empty bool
	for _, ie := range container {
		switch ie.ID {
		case sbcap.IEBroadcastCancelledAreaList:
			cancelled = true
			area, err := sbcap.DecodeCancelledAreaList(ie.Value)
			if err != nil || len(area.Cells) != 1 || area.Cells[0].Broadcasts == nil || *area.Cells[0].Broadcasts != 3 {
				t.Fatalf("cancelled area=%+v err=%v", area, err)
			}
		case sbcap.IEBroadcastEmptyAreaList:
			empty = true
			ids, err := sbcap.DecodeBroadcastEmptyAreaList(ie.Value)
			if err != nil || len(ids) != 1 {
				t.Fatalf("empty area=%x ids=%x err=%v", ie.Value, ids, err)
			}
		}
	}
	if cancelled != wantCancelled || empty != wantEmpty {
		t.Fatalf("cancelled=%v empty=%v, want %v/%v", cancelled, empty, wantCancelled, wantEmpty)
	}
}

func mustDecodeHex(t *testing.T, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustPWSIdentity(t *testing.T, v [2]byte) []byte {
	t.Helper()
	b, err := encodePWSIdentity(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encodePWSIdentity(v [2]byte) ([]byte, error) {
	w := aper.NewBitWriter()
	if err := aper.EncodeBitString(w, aper.BitString{Bytes: v[:], NumBits: 16}, 16, 16); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

func encodePWSInteger(v, min, max int64) []byte {
	w := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(w, v, min, max)
	return w.Bytes()
}
