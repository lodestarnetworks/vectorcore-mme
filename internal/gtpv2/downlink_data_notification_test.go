// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"net"
	"testing"
)

func TestDecodeDownlinkDataNotification(t *testing.T) {
	ebi := uint8(6)
	arp := uint8(8)
	delay := uint8(4)
	msg := &Message{
		Type:   MsgDownlinkDataNotification,
		TEID:   0x01020304,
		SeqNum: 0x10203,
		IEs: []IE{
			EncodeEBI(ebi, 0),
			EncodeARP(arp),
			EncodeIMSI("311435000954019"),
			EncodeFTEID(IFTypeS11S4SGW, 0x55667788, net.ParseIP("198.51.100.146"), 0),
			EncodeDelayValue(delay),
			EncodePagingServiceInfo([]byte{0xaa, 0xbb}),
		},
	}

	got, err := DecodeDownlinkDataNotification(msg)
	if err != nil {
		t.Fatalf("DecodeDownlinkDataNotification: %v", err)
	}
	if got.TEID != msg.TEID || got.SeqNum != msg.SeqNum {
		t.Fatalf("decoded header got teid=0x%x seq=0x%x, want teid=0x%x seq=0x%x", got.TEID, got.SeqNum, msg.TEID, msg.SeqNum)
	}
	if got.EBI == nil || *got.EBI != ebi {
		t.Fatalf("decoded EBI got %v, want %d", got.EBI, ebi)
	}
	if len(got.EBIs) != 1 || got.EBIs[0] != ebi {
		t.Fatalf("decoded EBI set got %v, want [%d]", got.EBIs, ebi)
	}
	if got.ARP == nil || *got.ARP != arp {
		t.Fatalf("decoded ARP got %v, want %d", got.ARP, arp)
	}
	if got.IMSI != "311435000954019" {
		t.Fatalf("decoded IMSI got %q", got.IMSI)
	}
	if got.SenderFTEID == nil || got.SenderFTEID.TEID != 0x55667788 {
		t.Fatalf("decoded SenderFTEID got %+v", got.SenderFTEID)
	}
	if got.DelayValue == nil || *got.DelayValue != delay {
		t.Fatalf("decoded DelayValue got %v, want %d", got.DelayValue, delay)
	}
	if string(got.PagingServiceInfo) != string([]byte{0xaa, 0xbb}) {
		t.Fatalf("decoded PagingServiceInfo got %x", got.PagingServiceInfo)
	}
}

func TestDecodeDownlinkDataNotificationOwnsEveryDistinctEBI(t *testing.T) {
	msg := &Message{
		Type: MsgDownlinkDataNotification, TEID: 0x01020304, SeqNum: 0x010203,
		IEs: []IE{EncodeEBI(5, 0), EncodeEBI(6, 0)},
	}
	got, err := DecodeDownlinkDataNotification(msg)
	if err != nil {
		t.Fatalf("DecodeDownlinkDataNotification: %v", err)
	}
	if got.EBI == nil || *got.EBI != 5 || len(got.EBIs) != 2 || got.EBIs[0] != 5 || got.EBIs[1] != 6 {
		t.Fatalf("decoded multi-EBI request got first=%v all=%v", got.EBI, got.EBIs)
	}
	if len(got.AdditionalEBIRawIE) != 0 {
		t.Fatalf("additional EBI remained opaque: %+v", got.AdditionalEBIRawIE)
	}
}

func TestDecodeDownlinkDataNotificationRejectsDuplicateOrZeroEBI(t *testing.T) {
	for _, tc := range []struct {
		name string
		ies  []IE
	}{
		{name: "duplicate", ies: []IE{EncodeEBI(5, 0), EncodeEBI(5, 0)}},
		{name: "zero", ies: []IE{EncodeEBI(0, 0)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeDownlinkDataNotification(&Message{
				Type: MsgDownlinkDataNotification, TEID: 0x01020304, SeqNum: 0x010203, IEs: tc.ies,
			})
			if err == nil || DecodeErrorCause(err) != CauseMandatoryIEIncorrect {
				t.Fatalf("decode error got %v/cause %d, want mandatory IE incorrect", err, DecodeErrorCause(err))
			}
		})
	}
}

func TestEncodeDecodeDownlinkDataNotificationAck(t *testing.T) {
	delay := uint8(3)
	wire := EncodeDownlinkDataNotificationAck(0x11223344, 0x010203, CauseRequestAccepted, &delay)

	msg, err := Decode(wire)
	if err != nil {
		t.Fatalf("Decode ack wire: %v", err)
	}
	if msg.Type != MsgDownlinkDataNotificationAck {
		t.Fatalf("ack type got %d, want %d", msg.Type, MsgDownlinkDataNotificationAck)
	}
	if msg.TEID != 0x11223344 || msg.SeqNum != 0x010203 {
		t.Fatalf("ack header got teid=0x%x seq=0x%x", msg.TEID, msg.SeqNum)
	}

	ack, err := DecodeDownlinkDataNotificationAck(msg)
	if err != nil {
		t.Fatalf("DecodeDownlinkDataNotificationAck: %v", err)
	}
	if ack.Cause != CauseRequestAccepted {
		t.Fatalf("ack cause got %d, want %d", ack.Cause, CauseRequestAccepted)
	}
	if ack.DelayValue == nil || *ack.DelayValue != delay {
		t.Fatalf("ack delay got %v, want %d", ack.DelayValue, delay)
	}
}

func TestEncodeDecodeDownlinkDataNotificationAckCause110(t *testing.T) {
	const (
		teid = uint32(0x55667788)
		seq  = uint32(0x0a0b0c)
	)
	wire := EncodeDownlinkDataNotificationAck(teid, seq, CauseTemporarilyRejectedHandoverTAU, nil)
	msg, err := Decode(wire)
	if err != nil {
		t.Fatalf("Decode cause-110 Ack wire: %v", err)
	}
	ack, err := DecodeDownlinkDataNotificationAck(msg)
	if err != nil {
		t.Fatalf("DecodeDownlinkDataNotificationAck: %v", err)
	}
	if msg.TEID != teid || msg.SeqNum != seq || ack.Cause != CauseTemporarilyRejectedHandoverTAU || ack.DelayValue != nil {
		t.Fatalf("cause-110 Ack got header=%#x/%#x cause=%d delay=%v", msg.TEID, msg.SeqNum, ack.Cause, ack.DelayValue)
	}
}

func TestEncodeDecodeDownlinkDataNotificationFailureIndication(t *testing.T) {
	wire := EncodeDownlinkDataNotificationFailureIndication(0x01020304, 0x020304, CauseUnableToPageUE, "311435000954019")

	msg, err := Decode(wire)
	if err != nil {
		t.Fatalf("Decode failure wire: %v", err)
	}
	if msg.Type != MsgDownlinkDataNotificationFail {
		t.Fatalf("failure type got %d, want %d", msg.Type, MsgDownlinkDataNotificationFail)
	}

	fi, err := DecodeDownlinkDataNotificationFailureIndication(msg)
	if err != nil {
		t.Fatalf("DecodeDownlinkDataNotificationFailureIndication: %v", err)
	}
	if fi.Cause != CauseUnableToPageUE {
		t.Fatalf("failure cause got %d, want %d", fi.Cause, CauseUnableToPageUE)
	}
	if fi.IMSI != "311435000954019" {
		t.Fatalf("failure IMSI got %q", fi.IMSI)
	}
}
