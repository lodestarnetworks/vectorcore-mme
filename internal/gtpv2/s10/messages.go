// Package s10 implements the GTPv2-C S10 interface (MME ↔ MME).
// Both the "new MME" role (sends Context Request) and the "old MME" role
// (receives Context Request, sends Context Response) run in the same Server.
package s10

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
)

// ContextRequest is sent by the new MME to the old MME to fetch a UE context.
type ContextRequest struct {
	OldGUTI       emm.GUTI    // Native old GUTI from the initial TAU.
	SenderFTEID   gtpv2.FTEID // new MME S10 IP + local TEID
	RawTAURequest []byte      // complete NAS TAU Request PDU; old MME extracts GUTI from it
}

// ContextResponse is sent by the old MME to the new MME.
type ContextResponse struct {
	Cause         uint8
	IMSI          string
	SenderFTEID   gtpv2.FTEID // old MME S10 IP + local TEID (used as header TEID in CTX-Ack)
	MMContext     gtpv2.MMContextParams
	PDNConnection gtpv2.PDNParams
}

// ContextAcknowledge is sent by the new MME to confirm context acceptance.
type ContextAcknowledge struct {
	Cause uint8
}

// EncodeContextRequest encodes a Context Request. The GTPv2 header TEID is peerTEID
// (the old MME's S10 TEID — 0 on first contact before old MME has allocated one).
func EncodeContextRequest(req *ContextRequest, seqNum, peerTEID uint32) []byte {
	ies := []gtpv2.IE{
		gtpv2.EncodeFTEID(gtpv2.IFTypeS10MME, req.SenderFTEID.TEID, req.SenderFTEID.IP, 0),
		{Type: gtpv2.IETypeGUTI, Value: req.OldGUTI.Encode()[2:]},
		gtpv2.EncodeCompleteTAURequestMsg(req.RawTAURequest),
	}
	msg := &gtpv2.Message{
		Type:   gtpv2.MsgContextRequest,
		TEID:   peerTEID,
		SeqNum: seqNum,
		IEs:    ies,
	}
	return gtpv2.Encode(msg)
}

// This profile carries one PDN. Never drop a second PDN or select the first of
// two conflicting copies of an identity, security context, cause or endpoint.
func validateContextIEs(m *gtpv2.Message) error {
	if m == nil {
		return fmt.Errorf("s10: missing message")
	}
	seen := make(map[[2]uint8]bool)
	for _, ie := range m.IEs {
		switch ie.Type {
		case gtpv2.IETypeCause, gtpv2.IETypeGUTI, gtpv2.IETypeCompleteRequestMsg, gtpv2.IETypeIMSI, gtpv2.IETypeMSISDN, gtpv2.IETypeFTEID, gtpv2.IETypeMMContext, gtpv2.IETypePDNConnection:
			if ie.Type == gtpv2.IETypePDNConnection && ie.Instance != 0 {
				return fmt.Errorf("s10: unsupported PDN instance")
			}
			k := [2]uint8{ie.Type, ie.Instance}
			if seen[k] {
				return fmt.Errorf("s10: repeated IE %d instance %d", ie.Type, ie.Instance)
			}
			seen[k] = true
		}
	}
	return nil
}

// DecodeContextRequest decodes the IEs of a Context Request message.
func DecodeContextRequest(m *gtpv2.Message) (*ContextRequest, error) {
	if err := validateContextIEs(m); err != nil {
		return nil, err
	}
	if m.Type != gtpv2.MsgContextRequest {
		return nil, fmt.Errorf("s10: expected ContextRequest (130), got %d", m.Type)
	}
	req := &ContextRequest{}
	if fteidIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeFTEID, 0); fteidIE != nil {
		f, err := gtpv2.DecodeFTEID(fteidIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode Sender F-TEID: %w", err)
		}
		req.SenderFTEID = *f
	} else {
		return nil, fmt.Errorf("s10: ContextRequest missing Sender F-TEID IE")
	}
	gutiIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeGUTI, 0)
	if gutiIE == nil || len(gutiIE.Value) != 10 {
		return nil, fmt.Errorf("s10: missing or invalid native old GUTI")
	}
	v := gutiIE.Value
	copy(req.OldGUTI.PLMN[:], v[:3])
	req.OldGUTI.MMEGI = binary.BigEndian.Uint16(v[3:5])
	req.OldGUTI.MMEC = v[5]
	req.OldGUTI.MTMSI = binary.BigEndian.Uint32(v[6:])
	complete := gtpv2.FindIE(m.IEs, gtpv2.IETypeCompleteRequestMsg, 0)
	if complete == nil || len(complete.Value) < 2 || complete.Value[0] != 1 {
		return nil, fmt.Errorf("s10: missing or invalid Complete TAU Request Message")
	}
	req.RawTAURequest = append([]byte(nil), complete.Value[1:]...)
	return req, nil
}

// EncodeContextResponse encodes a Context Response. peerTEID is the new MME's S10 local TEID
// (from ContextRequest.SenderFTEID.TEID), placed in the GTPv2 header so the new MME
// can correlate the response.
func EncodeContextResponse(resp *ContextResponse, seqNum, peerTEID uint32) ([]byte, error) {
	ies := []gtpv2.IE{gtpv2.EncodeCause(resp.Cause)}
	if resp.Cause == gtpv2.CauseRequestAccepted {
		mm, err := gtpv2.EncodeMMContext(resp.MMContext)
		if err != nil {
			return nil, err
		}
		if err := ValidateTransferIdentities(resp.IMSI, resp.MMContext.MSISDN); err != nil {
			return nil, err
		}
		pdn, err := gtpv2.EncodePDNConnection(resp.PDNConnection)
		if err != nil {
			return nil, err
		}
		sgw := resp.PDNConnection.SGWC_FTEID
		if sgw.TEID == 0 || sgw.InterfaceType != gtpv2.IFTypeS11S4SGW || !sgw.IP.To4().IsGlobalUnicast() {
			return nil, fmt.Errorf("s10: missing SGW S11 control endpoint")
		}
		ies = append(ies, gtpv2.EncodeIMSI(resp.IMSI),
			gtpv2.EncodeFTEID(gtpv2.IFTypeS10MME, resp.SenderFTEID.TEID, resp.SenderFTEID.IP, 0),
			gtpv2.EncodeFTEID(gtpv2.IFTypeS11S4SGW, sgw.TEID, sgw.IP, 1), mm, pdn)
		if resp.MMContext.MSISDN != "" {
			ies = append(ies, gtpv2.EncodeMSISDN(resp.MMContext.MSISDN))
		}
	}
	return gtpv2.Encode(&gtpv2.Message{Type: gtpv2.MsgContextResponse, TEID: peerTEID, SeqNum: seqNum, IEs: ies}), nil
}

// ValidateTransferIdentities checks the decimal E.212 IMSI and optional E.164
// MSISDN before encoding either as TBCD digits.
func ValidateTransferIdentities(imsi, msisdn string) error {
	if len(imsi) < 5 || len(imsi) > 15 || len(msisdn) > 15 {
		return fmt.Errorf("s10: invalid subscriber identity length")
	}
	for _, field := range []string{imsi, msisdn} {
		for i := range field {
			if field[i] < '0' || field[i] > '9' {
				return fmt.Errorf("s10: invalid subscriber identity digit")
			}
		}
	}
	return nil
}

func decodeTransferDigits(ie *gtpv2.IE) (string, error) {
	digits, err := gtpv2.DecodeIMSI(ie)
	if err != nil {
		return "", err
	}
	if len(digits) > 15 || !bytes.Equal(gtpv2.EncodeIMSI(digits).Value, ie.Value) {
		return "", fmt.Errorf("s10: noncanonical subscriber identity")
	}
	return digits, nil
}

// DecodeContextResponse decodes the IEs of a Context Response message.
func DecodeContextResponse(m *gtpv2.Message) (*ContextResponse, error) {
	if err := validateContextIEs(m); err != nil {
		return nil, err
	}
	if m.Type != gtpv2.MsgContextResponse {
		return nil, fmt.Errorf("s10: expected ContextResponse (131), got %d", m.Type)
	}
	resp := &ContextResponse{}
	if causeIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeCause, 0); causeIE != nil {
		c, err := gtpv2.DecodeCause(causeIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode Cause: %w", err)
		}
		resp.Cause = c
	}
	if resp.Cause == 0 {
		return nil, fmt.Errorf("s10: missing cause")
	}
	if resp.Cause != gtpv2.CauseRequestAccepted {
		return resp, nil
	}
	// Additional top-level state (for example charging or CS registration)
	// cannot be reconstructed by this single-session profile.
	for _, ie := range m.IEs {
		allowed := ie.Instance == 0
		switch ie.Type {
		case gtpv2.IETypeCause, gtpv2.IETypeIMSI, gtpv2.IETypeMSISDN, gtpv2.IETypeMMContext, gtpv2.IETypePDNConnection:
		case gtpv2.IETypeFTEID:
			allowed = ie.Instance <= 1
		default:
			allowed = false
		}
		if !allowed {
			return nil, fmt.Errorf("s10: unsupported context IE %d instance %d", ie.Type, ie.Instance)
		}
	}
	if imsiIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeIMSI, 0); imsiIE != nil {
		imsi, err := decodeTransferDigits(imsiIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode IMSI: %w", err)
		}
		resp.IMSI = imsi
	}
	if fteidIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeFTEID, 0); fteidIE != nil {
		f, err := gtpv2.DecodeFTEID(fteidIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode Sender F-TEID: %w", err)
		}
		resp.SenderFTEID = *f
	}
	if mmIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeMMContext, 0); mmIE != nil {
		p, err := gtpv2.DecodeMMContext(mmIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode MMContext: %w", err)
		}
		resp.MMContext = *p
	}
	if pdnIE := gtpv2.FindIE(m.IEs, gtpv2.IETypePDNConnection, 0); pdnIE != nil {
		p, err := gtpv2.DecodePDNConnection(pdnIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode PDNConnection: %w", err)
		}
		resp.PDNConnection = *p
	}
	sgw, err := gtpv2.DecodeFTEID(gtpv2.FindIE(m.IEs, gtpv2.IETypeFTEID, 1))
	if err != nil || sgw.InterfaceType != gtpv2.IFTypeS11S4SGW || sgw.TEID == 0 || !sgw.IP.To4().IsGlobalUnicast() {
		return nil, fmt.Errorf("s10: missing or invalid SGW S11 control endpoint")
	}
	resp.PDNConnection.SGWC_FTEID = *sgw
	if resp.IMSI == "" || len(resp.MMContext.KASME) != 32 || resp.PDNConnection.APN == "" {
		return nil, fmt.Errorf("s10: incomplete accepted Context Response")
	}
	if number := gtpv2.FindIE(m.IEs, gtpv2.IETypeMSISDN, 0); number != nil {
		msisdn, err := decodeTransferDigits(number)
		if err != nil {
			return nil, err
		}
		resp.MMContext.MSISDN = msisdn
	}
	if err := ValidateTransferIdentities(resp.IMSI, resp.MMContext.MSISDN); err != nil {
		return nil, err
	}
	resp.MMContext.APN = resp.PDNConnection.APN
	return resp, nil
}

// EncodeContextAcknowledge encodes a Context Acknowledge. peerTEID is the old MME's
// S10 local TEID (from ContextResponse.SenderFTEID.TEID).
func EncodeContextAcknowledge(cause uint8, seqNum, peerTEID uint32) []byte {
	ies := []gtpv2.IE{gtpv2.EncodeCause(cause)}
	msg := &gtpv2.Message{
		Type:   gtpv2.MsgContextAcknowledge,
		TEID:   peerTEID,
		SeqNum: seqNum,
		IEs:    ies,
	}
	return gtpv2.Encode(msg)
}

// DecodeContextAcknowledge decodes a Context Acknowledge message.
func DecodeContextAcknowledge(m *gtpv2.Message) (*ContextAcknowledge, error) {
	if err := validateContextIEs(m); err != nil {
		return nil, err
	}
	if m.Type != gtpv2.MsgContextAcknowledge {
		return nil, fmt.Errorf("s10: expected ContextAcknowledge (132), got %d", m.Type)
	}
	ack := &ContextAcknowledge{}
	if causeIE := gtpv2.FindIE(m.IEs, gtpv2.IETypeCause, 0); causeIE != nil {
		c, err := gtpv2.DecodeCause(causeIE)
		if err != nil {
			return nil, fmt.Errorf("s10: decode Cause: %w", err)
		}
		ack.Cause = c
	}
	return ack, nil
}

// BuildSenderFTEID builds a FTEID from a UDP address (ip:port) and a locally allocated TEID.
func BuildSenderFTEID(localAddr string, teid uint32) (gtpv2.FTEID, error) {
	host, _, err := net.SplitHostPort(localAddr)
	if err != nil {
		// no port suffix — treat as bare IP
		host = localAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return gtpv2.FTEID{}, fmt.Errorf("s10: invalid local addr %q", localAddr)
	}
	return gtpv2.FTEID{InterfaceType: gtpv2.IFTypeS10MME, TEID: teid, IP: ip.To4()}, nil
}
