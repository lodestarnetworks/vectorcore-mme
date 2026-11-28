// Modified for the Lodestar Networks distribution of VectorCore MME.

package sms

import (
	"bytes"
	"testing"
)

func TestCPRPDataMO(t *testing.T) {
	rp := []byte{0, 7, 0, 2, 0x91, 0x21, 3, 1, 2, 3}
	cp, err := EncodeCPData(3, rp)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCP(cp)
	if err != nil || !bytes.Equal(got.RPDU, rp) {
		t.Fatalf("CP %#v %v", got, err)
	}
	data, err := DecodeRPDataMO(got.RPDU)
	if err != nil || data.Reference != 7 || !bytes.Equal(data.TPDU, []byte{1, 2, 3}) {
		t.Fatalf("RP %#v %v", data, err)
	}
}

func TestCPTransactionIdentifierDirection(t *testing.T) {
	cp, err := EncodeCPDataWithDirection(5, true, []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if cp[0] != 0xd9 {
		t.Fatalf("CP header = %#x", cp[0])
	}
	decoded, err := DecodeCP(cp)
	if err != nil || decoded.TI != 5 || !decoded.TransactionIDFlag {
		t.Fatalf("DecodeCP = %#v, %v", decoded, err)
	}
	ack, err := EncodeCPAckWithDirection(decoded.TI, decoded.TransactionIDFlag)
	if err != nil || !bytes.Equal(ack, []byte{0xd9, CPAck}) {
		t.Fatalf("CP-ACK = %x, %v", ack, err)
	}
}

func TestCiscoMOCPAcknowledgementTransactionIdentifierDirection(t *testing.T) {
	// Cisco trace: UE 29 01 ...; MME  a9 04; MME a9 01 02 03 11;
	// UE 29 04.  The MME must invert TIO for both of its CP responses.
	const ueHeader = byte(0x29)
	ue, err := DecodeCP([]byte{ueHeader, CPData, 2, RPDataMO, 0x11})
	if err != nil {
		t.Fatal(err)
	}
	immediateAck, err := EncodeCPAckWithDirection(ue.TI, !ue.TransactionIDFlag)
	if err != nil || !bytes.Equal(immediateAck, []byte{0xa9, CPAck}) {
		t.Fatalf("immediate CP-ACK = %x, %v", immediateAck, err)
	}
	rpAck, err := EncodeRPAckToMS(0x11, nil)
	if err != nil {
		t.Fatal(err)
	}
	finalData, err := EncodeCPDataWithDirection(ue.TI, !ue.TransactionIDFlag, rpAck)
	if err != nil || !bytes.Equal(finalData, []byte{0xa9, CPData, 2, RPAckNetwork, 0x11}) {
		t.Fatalf("CP-DATA/RP-ACK = %x, %v", finalData, err)
	}
	finalAck, err := DecodeCP([]byte{ueHeader, CPAck})
	if err != nil || finalAck.TI != ue.TI || finalAck.TransactionIDFlag != ue.TransactionIDFlag {
		t.Fatalf("final UE CP-ACK = %#v, %v", finalAck, err)
	}
}

func TestCiscoMTCPAcknowledgementTransactionIdentifierDirection(t *testing.T) {
	// Cisco MT trace: MME 09 01 ...; UE 89 01 ...; MME 09 04.
	rpData, err := EncodeRPDataMT(0xff, []byte{0x91, 0x51, 0x55, 0x00, 0x00, 0x00, 0xf0}, []byte{4, 0xaa})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := EncodeCPDataWithDirection(0, false, rpData)
	if err != nil || initial[0] != 0x09 {
		t.Fatalf("MT CP-DATA header = %x, %v", initial, err)
	}
	ueRP, err := EncodeCPDataWithDirection(0, true, []byte{RPAckMO, 0xff})
	if err != nil {
		t.Fatal(err)
	}
	ue, err := DecodeCP(ueRP)
	if err != nil || !ue.TransactionIDFlag || ue.TI != 0 {
		t.Fatalf("UE RP-ACK CP-DATA = %#v, %v", ue, err)
	}
	finalAck, err := EncodeCPAckWithDirection(ue.TI, !ue.TransactionIDFlag)
	if err != nil || !bytes.Equal(finalAck, []byte{0x09, CPAck}) {
		t.Fatalf("final MT CP-ACK = %x, %v", finalAck, err)
	}
}
func TestRejectMalformed(t *testing.T) {
	if _, err := DecodeCP([]byte{0x09, CPData, 2, 9}); err == nil {
		t.Fatal("accepted malformed CP")
	}
	if _, err := DecodeRPDataMO([]byte{0, 1, 0}); err == nil {
		t.Fatal("accepted malformed RP")
	}
}

func TestDecodeRPAckAndErrorMO(t *testing.T) {
	ref, payload, err := DecodeRPAckMO([]byte{RPAckMO, 9, RPUserDataIEI, 2, 0xaa, 0xbb})
	if err != nil || ref != 9 || !bytes.Equal(payload, []byte{0xaa, 0xbb}) {
		t.Fatalf("RP-ACK: ref=%d payload=%x err=%v", ref, payload, err)
	}
	ref, cause, err := DecodeRPErrorMO([]byte{RPErrorMO, 9, 1, 95})
	if err != nil || ref != 9 || cause != 95 {
		t.Fatalf("RP-ERROR: ref=%d cause=%d err=%v", ref, cause, err)
	}
}
