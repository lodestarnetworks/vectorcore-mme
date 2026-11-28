// Modified for the Lodestar Networks distribution of VectorCore MME.

package gtpv2

import (
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"testing"
)

func TestDecodeCreateBearerRequestRejectsMissingMandatoryIEs(t *testing.T) {
	baseBearer := []IE{
		EncodeEBI(0, 0),
		EncodeBearerQoS(9, 8, false, true),
		{Type: IETypeTFT, Instance: 0, Value: []byte{0x20}},
		EncodeFTEID(IFTypeS1USGW, 0x01020304, net.ParseIP("192.0.2.25"), 0),
	}

	cases := []struct {
		name string
		ies  []IE
		want error
	}{
		{
			name: "missing linked ebi",
			ies: []IE{
				EncodeGrouped(IETypeBearerContext, 0, baseBearer),
			},
			want: ErrMandatoryIEMissing,
		},
		{
			name: "missing bearer qos",
			ies: []IE{
				EncodeEBI(6, 0),
				EncodeGrouped(IETypeBearerContext, 0, []IE{
					EncodeEBI(0, 0),
					{Type: IETypeTFT, Instance: 0, Value: []byte{0x20}},
					EncodeFTEID(IFTypeS1USGW, 0x01020304, net.ParseIP("192.0.2.25"), 0),
				}),
			},
			want: ErrMandatoryIEMissing,
		},
		{
			name: "missing tft",
			ies: []IE{
				EncodeEBI(6, 0),
				EncodeGrouped(IETypeBearerContext, 0, []IE{
					EncodeEBI(0, 0),
					EncodeBearerQoS(9, 8, false, true),
					EncodeFTEID(IFTypeS1USGW, 0x01020304, net.ParseIP("192.0.2.25"), 0),
				}),
			},
			want: ErrMandatoryIEMissing,
		},
		{
			name: "missing sgw fteid",
			ies: []IE{
				EncodeEBI(6, 0),
				EncodeGrouped(IETypeBearerContext, 0, []IE{
					EncodeEBI(0, 0),
					EncodeBearerQoS(9, 8, false, true),
					{Type: IETypeTFT, Instance: 0, Value: []byte{0x20}},
				}),
			},
			want: ErrConditionalIEMissing,
		},
		{
			name: "missing pgw fteid",
			ies: []IE{
				EncodeEBI(6, 0),
				EncodeGrouped(IETypeBearerContext, 0, []IE{
					EncodeEBI(0, 0),
					EncodeBearerQoS(9, 8, false, true),
					{Type: IETypeTFT, Instance: 0, Value: []byte{0x20}},
					EncodeFTEID(IFTypeS1USGW, 0x01020304, net.ParseIP("192.0.2.25"), 0),
				}),
			},
			want: ErrConditionalIEMissing,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeCreateBearerRequest(&Message{
				Type: MsgCreateBearerRequest,
				IEs:  tc.ies,
			})
			if err == nil {
				t.Fatal("DecodeCreateBearerRequest unexpectedly succeeded")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDecodeCreateBearerRequestRejectsInvalidMandatoryIEs(t *testing.T) {
	_, err := DecodeCreateBearerRequest(&Message{
		Type: MsgCreateBearerRequest,
		IEs: []IE{
			EncodeEBI(6, 0),
			EncodeGrouped(IETypeBearerContext, 0, []IE{
				EncodeEBI(0, 0),
				{Type: IETypeBearerQoS, Instance: 0, Value: []byte{0x01}},
				{Type: IETypeTFT, Instance: 0, Value: []byte{0x20}},
				{Type: IETypeFTEID, Instance: 0, Value: []byte{0x40 | IFTypeS1USGW, 0x11, 0x22, 0x33, 0x44}},
			}),
		},
	})
	if err == nil {
		t.Fatal("DecodeCreateBearerRequest unexpectedly succeeded")
	}
	if !errors.Is(err, ErrMandatoryIEIncorrect) {
		t.Fatalf("error got %v, want %v", err, ErrMandatoryIEIncorrect)
	}
}

func TestDecodeUpdateBearerRequestRejectsMissingMandatoryEBI(t *testing.T) {
	_, err := DecodeUpdateBearerRequest(&Message{
		Type: MsgUpdateBearerRequest,
		IEs: []IE{
			EncodeGrouped(IETypeBearerContext, 0, []IE{
				{Type: IETypeTFT, Instance: 0, Value: []byte{0xa4, 0x04}},
			}),
		},
	})
	if err == nil {
		t.Fatal("DecodeUpdateBearerRequest unexpectedly succeeded")
	}
	if !errors.Is(err, ErrMandatoryIEMissing) {
		t.Fatalf("error got %v, want %v", err, ErrMandatoryIEMissing)
	}
}

func TestDecodeUpdateBearerRequestRejectsInvalidOptionalIEs(t *testing.T) {
	_, err := DecodeUpdateBearerRequest(&Message{
		Type: MsgUpdateBearerRequest,
		IEs: []IE{
			EncodeGrouped(IETypeBearerContext, 0, []IE{
				EncodeEBI(9, 0),
				{Type: IETypeBearerQoS, Instance: 0, Value: []byte{0x01}},
			}),
		},
	})
	if err == nil {
		t.Fatal("DecodeUpdateBearerRequest unexpectedly succeeded")
	}
	if !errors.Is(err, ErrMandatoryIEIncorrect) {
		t.Fatalf("error got %v, want %v", err, ErrMandatoryIEIncorrect)
	}
}

func TestDecodeDeleteBearerRequestRejectsMissingEBI(t *testing.T) {
	_, err := DecodeDeleteBearerRequest(&Message{
		Type: MsgDeleteBearerRequest,
		IEs:  []IE{},
	})
	if err == nil {
		t.Fatal("DecodeDeleteBearerRequest unexpectedly succeeded")
	}
	if !errors.Is(err, ErrMandatoryIEMissing) {
		t.Fatalf("error got %v, want %v", err, ErrMandatoryIEMissing)
	}
}

func TestDecodeDeleteBearerRequestRejectsGroupedContextWithoutEBI(t *testing.T) {
	_, err := DecodeDeleteBearerRequest(&Message{
		Type: MsgDeleteBearerRequest,
		IEs: []IE{
			EncodeGrouped(IETypeBearerContext, 0, []IE{
				{Type: IETypeCause, Instance: 0, Value: []byte{CauseRequestAccepted, 0}},
			}),
		},
	})
	if err == nil {
		t.Fatal("DecodeDeleteBearerRequest unexpectedly succeeded")
	}
	if !errors.Is(err, ErrMandatoryIEMissing) {
		t.Fatalf("error got %v, want %v", err, ErrMandatoryIEMissing)
	}
}

func TestDecodeDeleteBearerRequestPreservesLinkedAndDedicatedWireForms(t *testing.T) {
	t.Run("linked default bearer instance zero", func(t *testing.T) {
		raw := Encode(&Message{
			Type:   MsgDeleteBearerRequest,
			TEID:   0x11223344,
			SeqNum: 0x010203,
			IEs:    []IE{EncodeEBI(6, 0)},
		})
		msg, err := Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		req, err := DecodeDeleteBearerRequest(msg)
		if err != nil {
			t.Fatalf("DecodeDeleteBearerRequest: %v", err)
		}
		if !slices.Equal(req.LinkedEBIs, []uint8{6}) || len(req.EBIs) != 0 {
			t.Fatalf("decoded linked=%v dedicated=%v, want linked [6] only", req.LinkedEBIs, req.EBIs)
		}
	})

	t.Run("dedicated bearer instance one", func(t *testing.T) {
		req, err := DecodeDeleteBearerRequest(&Message{
			Type: MsgDeleteBearerRequest,
			IEs:  []IE{EncodeEBI(9, 1), EncodeEBI(10, 1)},
		})
		if err != nil {
			t.Fatalf("DecodeDeleteBearerRequest: %v", err)
		}
		if len(req.LinkedEBIs) != 0 || !slices.Equal(req.EBIs, []uint8{9, 10}) {
			t.Fatalf("decoded linked=%v dedicated=%v, want dedicated [9 10] only", req.LinkedEBIs, req.EBIs)
		}
	})

	t.Run("illegal mixed forms", func(t *testing.T) {
		_, err := DecodeDeleteBearerRequest(&Message{
			Type: MsgDeleteBearerRequest,
			IEs:  []IE{EncodeEBI(6, 0), EncodeEBI(9, 1)},
		})
		if !errors.Is(err, ErrMandatoryIEIncorrect) {
			t.Fatalf("error got %v, want mandatory IE incorrect", err)
		}
	})

	t.Run("failed bearer context is not a deletion target", func(t *testing.T) {
		req, err := DecodeDeleteBearerRequest(&Message{
			Type: MsgDeleteBearerRequest,
			IEs: []IE{
				EncodeEBI(9, 1),
				EncodeGrouped(IETypeBearerContext, 0, []IE{
					EncodeEBI(10, 0), EncodeCause(CauseContextNotFound),
				}),
			},
		})
		if err != nil {
			t.Fatalf("DecodeDeleteBearerRequest: %v", err)
		}
		if len(req.LinkedEBIs) != 0 || !slices.Equal(req.EBIs, []uint8{9}) {
			t.Fatalf("decoded linked=%v dedicated=%v, want dedicated [9] only", req.LinkedEBIs, req.EBIs)
		}
	})
}

func TestDecodeUpdateAndDeleteBearerRequestsPreservePTIAndCause(t *testing.T) {
	t.Run("update PTI round trip", func(t *testing.T) {
		raw := Encode(&Message{
			Type: MsgUpdateBearerRequest, TEID: 0x11223344, SeqNum: 0x010203,
			IEs: []IE{
				EncodePTI(254),
				EncodeGrouped(IETypeBearerContext, 0, []IE{EncodeEBI(9, 0)}),
			},
		})
		msg, err := Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		req, err := DecodeUpdateBearerRequest(msg)
		if err != nil {
			t.Fatalf("DecodeUpdateBearerRequest: %v", err)
		}
		if !req.PTIPresent || req.PTI != 254 {
			t.Fatalf("PTI got present=%t value=%d, want true/254", req.PTIPresent, req.PTI)
		}
	})

	t.Run("delete PTI and Cause round trip", func(t *testing.T) {
		raw := Encode(&Message{
			Type: MsgDeleteBearerRequest, TEID: 0x55667788, SeqNum: 0x040506,
			IEs: []IE{EncodeEBI(6, 0), EncodePTI(37), EncodeCause(CauseReactivationRequested)},
		})
		msg, err := Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		req, err := DecodeDeleteBearerRequest(msg)
		if err != nil {
			t.Fatalf("DecodeDeleteBearerRequest: %v", err)
		}
		if !req.PTIPresent || req.PTI != 37 || !req.CausePresent || req.Cause != CauseReactivationRequested {
			t.Fatalf("decoded PTI/Cause got pti=%d/%t cause=%d/%t", req.PTI, req.PTIPresent, req.Cause, req.CausePresent)
		}
	})

	t.Run("absent optionals remain distinguishable", func(t *testing.T) {
		req, err := DecodeDeleteBearerRequest(&Message{Type: MsgDeleteBearerRequest, IEs: []IE{EncodeEBI(9, 1)}})
		if err != nil {
			t.Fatalf("DecodeDeleteBearerRequest: %v", err)
		}
		if req.PTIPresent || req.PTI != 0 || req.CausePresent || req.Cause != 0 {
			t.Fatalf("absent optionals decoded as pti=%d/%t cause=%d/%t", req.PTI, req.PTIPresent, req.Cause, req.CausePresent)
		}
	})

	t.Run("six-octet Cause form", func(t *testing.T) {
		req, err := DecodeDeleteBearerRequest(&Message{
			Type: MsgDeleteBearerRequest,
			IEs: []IE{
				EncodeEBI(6, 0),
				{Type: IETypeCause, Instance: 0, Value: []byte{CauseReactivationRequested, 0, IETypeEBI, 0, 0, 0}},
			},
		})
		if err != nil {
			t.Fatalf("DecodeDeleteBearerRequest: %v", err)
		}
		if !req.CausePresent || req.Cause != CauseReactivationRequested {
			t.Fatalf("six-octet Cause got %d/%t", req.Cause, req.CausePresent)
		}
	})
}

func TestDecodeBearerRequestRejectsMalformedPTIAndCause(t *testing.T) {
	updateWithPTI := func(ptiIEs ...IE) error {
		ies := append([]IE(nil), ptiIEs...)
		ies = append(ies, EncodeGrouped(IETypeBearerContext, 0, []IE{EncodeEBI(9, 0)}))
		_, err := DecodeUpdateBearerRequest(&Message{Type: MsgUpdateBearerRequest, IEs: ies})
		return err
	}
	deleteWith := func(optionals ...IE) error {
		ies := append([]IE{EncodeEBI(9, 1)}, optionals...)
		_, err := DecodeDeleteBearerRequest(&Message{Type: MsgDeleteBearerRequest, IEs: ies})
		return err
	}

	tests := []struct {
		name string
		err  error
	}{
		{name: "update PTI empty", err: updateWithPTI(IE{Type: IETypePTI, Value: nil})},
		{name: "update PTI long", err: updateWithPTI(IE{Type: IETypePTI, Value: []byte{1, 2}})},
		{name: "update PTI unassigned", err: updateWithPTI(EncodePTI(0))},
		{name: "update PTI reserved", err: updateWithPTI(EncodePTI(255))},
		{name: "update PTI duplicate", err: updateWithPTI(EncodePTI(1), EncodePTI(2))},
		{name: "delete PTI unassigned", err: deleteWith(EncodePTI(0))},
		{name: "delete PTI reserved", err: deleteWith(EncodePTI(255))},
		{name: "delete PTI duplicate", err: deleteWith(EncodePTI(1), EncodePTI(2))},
		{name: "delete Cause short", err: deleteWith(IE{Type: IETypeCause, Value: []byte{CauseNetworkFailure}})},
		{name: "delete Cause long", err: deleteWith(IE{Type: IETypeCause, Value: []byte{CauseNetworkFailure, 0, 0}})},
		{name: "delete Cause reserved zero", err: deleteWith(EncodeCause(0))},
		{name: "delete Cause reserved one", err: deleteWith(EncodeCause(1))},
		{name: "delete Cause duplicate", err: deleteWith(EncodeCause(CauseNetworkFailure), EncodeCause(CauseReactivationRequested))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, ErrMandatoryIEIncorrect) {
				t.Fatalf("error got %v, want mandatory IE incorrect", tc.err)
			}
		})
	}
}

func TestEncodeDeleteBearerResponseUsesRequestSpecificShape(t *testing.T) {
	t.Run("linked default bearer is top-level instance zero", func(t *testing.T) {
		raw := EncodeDeleteBearerResponseContent(0x11223344, 7, CauseServiceNotSupported, DeleteBearerResponseContent{
			LinkedEBIs: []uint8{6},
		})
		msg, err := Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		linked := FindIE(msg.IEs, IETypeEBI, 0)
		if linked == nil {
			t.Fatal("missing top-level linked EBI")
		}
		if got, err := DecodeEBI(linked); err != nil || got != 6 {
			t.Fatalf("linked EBI got %d err=%v, want 6", got, err)
		}
		if FindIE(msg.IEs, IETypeBearerContext, 0) != nil {
			t.Fatal("linked-bearer response incorrectly contains grouped bearer context")
		}
	})

	t.Run("dedicated bearer is grouped with per-bearer cause", func(t *testing.T) {
		raw := EncodeDeleteBearerResponseContent(0x11223344, 8, CauseRequestAcceptedPartially, DeleteBearerResponseContent{
			Bearers: []DeleteBearerResponseBearer{{EBI: 9, Cause: CauseRequestAccepted}, {EBI: 10, Cause: CauseRequestRejected}},
		})
		msg, err := Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if FindIE(msg.IEs, IETypeEBI, 0) != nil {
			t.Fatal("dedicated response incorrectly contains top-level linked EBI")
		}
		var got []struct{ ebi, cause uint8 }
		for i := range msg.IEs {
			if msg.IEs[i].Type != IETypeBearerContext {
				continue
			}
			children, err := FindGroupedIEs(&msg.IEs[i])
			if err != nil {
				t.Fatalf("FindGroupedIEs: %v", err)
			}
			ebi, err := DecodeEBI(FindIE(children, IETypeEBI, 0))
			if err != nil {
				t.Fatalf("DecodeEBI: %v", err)
			}
			causeIE := FindIE(children, IETypeCause, 0)
			got = append(got, struct{ ebi, cause uint8 }{ebi: ebi, cause: causeIE.Value[0]})
		}
		want := []struct{ ebi, cause uint8 }{{9, CauseRequestAccepted}, {10, CauseRequestRejected}}
		if !slices.Equal(got, want) {
			t.Fatalf("grouped results got %v, want %v", got, want)
		}
	})
}

func TestCreateBearerResponseIncludesENBFTEID(t *testing.T) {
	out := EncodeCreateBearerResponse(0x12345678, 0x101, CauseRequestAccepted, []CreateBearerBearer{{
		EBI:        7,
		ENBS1UTEID: 0xaabbccdd,
		ENBS1UIP:   net.ParseIP("198.51.100.196").To4(),
	}})
	msg, err := Decode(out)
	if err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	if msg.Type != MsgCreateBearerResponse || msg.TEID != 0x12345678 || msg.SeqNum != 0x101 {
		t.Fatalf("response header got type=%d teid=0x%x seq=0x%x", msg.Type, msg.TEID, msg.SeqNum)
	}
	children, err := FindGroupedIEs(FindIE(msg.IEs, IETypeBearerContext, 0))
	if err != nil {
		t.Fatalf("FindGroupedIEs: %v", err)
	}
	f, err := DecodeFTEID(FindIE(children, IETypeFTEID, 0))
	if err != nil {
		t.Fatalf("DecodeFTEID: %v", err)
	}
	if f.InterfaceType != IFTypeS1UENB || f.TEID != 0xaabbccdd || !f.IP.Equal(net.ParseIP("198.51.100.196").To4()) {
		t.Fatalf("FTEID got %+v", f)
	}
}

func TestCreateBearerResponseIncludesReferenceStyleULIAndSGWFTEID(t *testing.T) {
	out := EncodeCreateBearerResponseWithMeta(0x6d0933c3, 0x86b, CauseRequestAccepted, []CreateBearerBearer{{
		EBI:        7,
		ENBS1UTEID: 0x7788c3a0,
		ENBS1UIP:   net.ParseIP("198.51.100.196").To4(),
		SGWS1UTEID: 0x2280f13f,
		SGWS1UIP:   net.ParseIP("198.51.100.146").To4(),
	}}, &CreateBearerResponseMeta{
		IncludeULI: true,
		ULIPLMN:    [3]byte{0x13, 0x51, 0x34},
		ULITAC:     1,
		ULIECI:     0x05300c81,
	})
	msg, err := Decode(out)
	if err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	if msg.TEID != 0x6d0933c3 {
		t.Fatalf("response TEID got 0x%x, want 0x6d0933c3", msg.TEID)
	}
	uli := FindIE(msg.IEs, IETypeULI, 0)
	if uli == nil {
		t.Fatal("ULI IE missing")
	}
	wantULI := EncodeULI([3]byte{0x13, 0x51, 0x34}, 1, 0x05300c81)
	if got := hex.EncodeToString(uli.Value); got != hex.EncodeToString(wantULI.Value) {
		t.Fatalf("ULI got %s, want %s", got, hex.EncodeToString(wantULI.Value))
	}
	children, err := FindGroupedIEs(FindIE(msg.IEs, IETypeBearerContext, 0))
	if err != nil {
		t.Fatalf("FindGroupedIEs: %v", err)
	}
	sgwFTEID, err := DecodeFTEID(FindIE(children, IETypeFTEID, FTEIDInstanceSGWU))
	if err != nil {
		t.Fatalf("Decode SGW FTEID: %v", err)
	}
	if sgwFTEID.InterfaceType != IFTypeS1USGW || sgwFTEID.TEID != 0x2280f13f || !sgwFTEID.IP.Equal(net.ParseIP("198.51.100.146").To4()) {
		t.Fatalf("SGW FTEID got %+v", sgwFTEID)
	}
}

func TestBearerProcedureResponsesUseShortCauseIE(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "create bearer",
			raw: EncodeCreateBearerResponse(0x12345678, 0x101, CauseRequestAccepted, []CreateBearerBearer{{
				EBI: 7,
			}}),
		},
		{
			name: "update bearer",
			raw: EncodeUpdateBearerResponse(0x12345678, 0x102, CauseRequestAccepted, []UpdateBearerBearer{{
				EBI: 7,
			}}),
		},
		{
			name: "delete bearer",
			raw:  EncodeDeleteBearerResponse(0x12345678, 0x103, CauseRequestAccepted, []uint8{7}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := Decode(tc.raw)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			causeIE := FindIE(msg.IEs, IETypeCause, 0)
			if causeIE == nil || len(causeIE.Value) != 2 {
				t.Fatalf("top-level Cause IE len got %d, want 2", len(causeIE.Value))
			}
			children, err := FindGroupedIEs(FindIE(msg.IEs, IETypeBearerContext, 0))
			if err != nil {
				t.Fatalf("FindGroupedIEs: %v", err)
			}
			bearerCause := FindIE(children, IETypeCause, 0)
			if bearerCause == nil || len(bearerCause.Value) != 2 {
				t.Fatalf("bearer Cause IE len got %d, want 2", len(bearerCause.Value))
			}
		})
	}
}

func TestUpdateBearerResponseIncludesReferenceStyleULI(t *testing.T) {
	out := EncodeUpdateBearerResponseWithMeta(0xc04dad7b, 0x23a, CauseRequestAccepted, []UpdateBearerBearer{{
		EBI: 9,
	}}, &UpdateBearerResponseMeta{
		IncludeULI: true,
		ULIPLMN:    [3]byte{0x13, 0x51, 0x34},
		ULITAC:     1,
		ULIECI:     0x000c8001,
	})
	msg, err := Decode(out)
	if err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	uli := FindIE(msg.IEs, IETypeULI, 0)
	if uli == nil {
		t.Fatal("ULI IE missing")
	}
	wantULI := EncodeULI([3]byte{0x13, 0x51, 0x34}, 1, 0x000c8001)
	if got := hex.EncodeToString(uli.Value); got != hex.EncodeToString(wantULI.Value) {
		t.Fatalf("ULI got %s, want %s", got, hex.EncodeToString(wantULI.Value))
	}
}

func TestDeleteBearerResponseIncludesReferenceStyleULIAndTimestamp(t *testing.T) {
	out := EncodeDeleteBearerResponseWithMeta(0xc04dad7b, 0x23e, CauseRequestAccepted, []uint8{9}, &DeleteBearerResponseMeta{
		IncludeULI:          true,
		ULIPLMN:             [3]byte{0x13, 0x51, 0x34},
		ULITAC:              1,
		ULIECI:              0x000c8001,
		IncludeULITimestamp: true,
		ULITimestamp:        0xedfe9032,
	})
	msg, err := Decode(out)
	if err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	uli := FindIE(msg.IEs, IETypeULI, 0)
	if uli == nil {
		t.Fatal("ULI IE missing")
	}
	wantULI := EncodeULI([3]byte{0x13, 0x51, 0x34}, 1, 0x000c8001)
	if got := hex.EncodeToString(uli.Value); got != hex.EncodeToString(wantULI.Value) {
		t.Fatalf("ULI got %s, want %s", got, hex.EncodeToString(wantULI.Value))
	}
	uliTS := FindIE(msg.IEs, IETypeULITimestamp, 0)
	if uliTS == nil {
		t.Fatal("ULI Timestamp IE missing")
	}
	if got := hex.EncodeToString(uliTS.Value); got != "edfe9032" {
		t.Fatalf("ULI Timestamp got %s, want edfe9032", got)
	}
}
