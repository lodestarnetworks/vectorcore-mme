// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

// Recovery keeps the exact PDN set in the primary session snapshot. Separate
// historical per-APN rows cannot identify which secondary PDNs still belong to
// this UE, and must not be replayed as live sessions after a restart.
type recoveryPDNSnapshot struct {
	APN                     string `json:"apn"`
	IMSIPv6Allowed          bool   `json:"ims_ipv6_allowed,omitempty"`
	PDNType                 uint8  `json:"pdn_type"`
	RequestedPDNType        uint8  `json:"requested_pdn_type,omitempty"`
	SubscribedPDNType       uint8  `json:"subscribed_pdn_type,omitempty"`
	SubscribedPDNTypePolicy uint8  `json:"subscribed_pdn_type_policy,omitempty"`
	NetworkPDNType          uint8  `json:"network_pdn_type,omitempty"`
	UEIPv4                  string `json:"ue_ipv4,omitempty"`
	UEIPv6                  string `json:"ue_ipv6,omitempty"`
	IPv6PrefixLength        uint8  `json:"ipv6_prefix_length,omitempty"`
	DefaultEBI              uint8  `json:"default_ebi"`
	LocalS11TEID            uint32 `json:"mme_s11_teid"`
	SGWS11TEID              uint32 `json:"sgw_s11_teid"`
	SGWS11IP                string `json:"sgw_s11_ip"`
	ConfirmedPGWControl     string `json:"confirmed_pgw_control,omitempty"`
	ConfirmedPGWTEID        uint32 `json:"confirmed_pgw_teid,omitempty"`
	ConfirmedPGWUser        string `json:"confirmed_pgw_user,omitempty"`
	ConfirmedPGWUserTEID    uint32 `json:"confirmed_pgw_user_teid,omitempty"`
	APNRestriction          *uint8 `json:"apn_restriction,omitempty"`
	SelectionMode           *uint8 `json:"selection_mode,omitempty"`
	QCI                     uint8  `json:"qci,omitempty"`
	APNAMBRDown             uint32 `json:"apn_ambr_down,omitempty"`
	APNAMBRUp               uint32 `json:"apn_ambr_up,omitempty"`
}

type recoveryBearerSummary struct {
	DefaultEBI uint8                 `json:"default_ebi"`
	SGWS1UTEID uint32                `json:"sgw_s1u_teid"`
	SGWS1UIP   string                `json:"sgw_s1u_ip"`
	ENBS1UTEID uint32                `json:"enb_s1u_teid"`
	ENBS1UIP   string                `json:"enb_s1u_ip"`
	PDNs       []recoveryPDNSnapshot `json:"pdns,omitempty"`
}

func (s *Server) persistUERecoverySnapshot(ue *uecontext.Context, recoveryState, sessionState string) {
	if !s.recoveryPersistent || s.store == nil || ue == nil {
		return
	}
	ueRec, sessRec := s.buildRecoveryRecordsLocked(ue, recoveryState, sessionState)
	if ueRec == nil || ueRec.IMSI == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.store.UpsertUERecoveryRecord(ctx, ueRec); err != nil {
			s.log.Warn("s1ap: failed to persist UE recovery record",
				zap.String("imsi", ueRec.IMSI), zap.Error(err))
		}
		if sessRec != nil {
			if err := s.store.UpsertSessionRecoveryRecord(ctx, sessRec); err != nil {
				s.log.Warn("s1ap: failed to persist session recovery record",
					zap.String("imsi", sessRec.IMSI), zap.String("apn", sessRec.APN), zap.Error(err))
			}
		}
	}()
}

func (s *Server) buildRecoveryRecordsLocked(ue *uecontext.Context, recoveryState, sessionState string) (*models.UERecoveryRecord, *models.SessionRecoveryRecord) {
	now := time.Now().UTC()
	ue.Lock()
	defer ue.Unlock()
	// A claimed IMSI is not authenticated ownership. Never enqueue an async
	// upsert from a failed temporary AKA context: its IMSI index may still
	// belong to a registered Context, or change before the DB write runs.
	// Checking this procedure gate while taking the snapshot avoids that
	// check-then-write ownership race without holding Manager locks over I/O.
	if ue.AuthChallengeUnconfirmed {
		return nil, nil
	}

	rec := &models.UERecoveryRecord{
		IMSI:                   ue.IMSI,
		IMEISV:                 ue.IMEI,
		MSISDN:                 ue.MSISDN,
		CallID:                 ue.MMEUES1APID,
		ContextID:              ue.MMEUES1APID,
		MMEInstance:            s.nfCfg.OriginHost,
		RestartEpoch:           s.restartEpoch,
		LastEMMState:           ue.EMMState.String(),
		LastECMState:           ue.ECMState.String(),
		RecoveryState:          recoveryState,
		NASIntegrityAlg:        ue.IntAlg,
		NASCipheringAlg:        ue.EncAlg,
		NASKSI:                 ue.NASKSI,
		UplinkNASCount:         uint32(ue.ULNASCount),
		DownlinkNASCount:       uint32(ue.DLNASCount),
		KASME:                  append([]byte(nil), ue.KASME...),
		ENBID:                  ue.ENBGlobalID,
		LastSeenAt:             &now,
		UpdatedAt:              now,
		ReachabilityState:      ue.ReachabilityState,
		LastReachabilityReason: ue.LastReachabilityReason,
		TerminalCleanupActive:  ue.ImplicitDetachCleanupStarted,
		ReachabilityGeneration: ue.MobileReachableGeneration,
	}
	if !ue.MobileReachableDeadline.IsZero() {
		v := ue.MobileReachableDeadline
		rec.MobileReachableDeadline = &v
	}
	if !ue.ImplicitDetachDeadline.IsZero() {
		v := ue.ImplicitDetachDeadline
		rec.ImplicitDetachDeadline = &v
	}
	if !ue.ImplicitDetachCleanupDeadline.IsZero() {
		v := ue.ImplicitDetachCleanupDeadline
		rec.TerminalCleanupDeadline = &v
	}
	if !ue.LastReachabilityRefresh.IsZero() {
		v := ue.LastReachabilityRefresh
		rec.LastReachabilityRefresh = &v
	}
	if recoveryState == models.RecoveryStateActiveSnapshot || recoveryState == models.RecoveryStateRecovered {
		rec.AttachedAt = &now
	}
	if recoveryState == models.RecoveryStateStaleAfterRestart {
		rec.StaleAt = &now
	}
	if ue.GUTI != nil {
		rec.CurrentGUTI = uecontext.SerialiseGUTI(ue.GUTI)
		rec.GUTIMMEGID = ue.GUTI.MMEGI
		rec.GUTIMMECode = ue.GUTI.MMEC
		rec.GUTIMTMSI = ue.GUTI.MTMSI
		rec.GUTIMCC, rec.GUTIMNC = decodePLMNFields(ue.GUTI.PLMN)
	}
	if ue.TAI != nil {
		rec.TAC = ue.TAI.TAC
		rec.TAIMCC, rec.TAIMNC = decodePLMNFields(ue.TAI.PLMN)
	}
	if ue.ECGIECI != 0 {
		rec.ECGI = fmt.Sprintf("%02X%02X%02X%07X", ue.ECGIPLMN[0], ue.ECGIPLMN[1], ue.ECGIPLMN[2], ue.ECGIECI)
	}

	var sess *models.SessionRecoveryRecord
	if ue.APN != "" || ue.DefaultEBI != 0 || ue.SGWC_TEID != 0 || ue.SGWAddress != "" {
		sess = &models.SessionRecoveryRecord{
			IMSI:          ue.IMSI,
			CallID:        ue.MMEUES1APID,
			ContextID:     ue.MMEUES1APID,
			MMEInstance:   s.nfCfg.OriginHost,
			RestartEpoch:  s.restartEpoch,
			APN:           ue.APN,
			PDNType:       recoveryPDNTypeName(ue.NetworkPDNType, ue.UEIPv4, ue.UEIPv6),
			DefaultEBI:    ue.DefaultEBI,
			LinkedEBI:     ue.DefaultEBI,
			MMES11TEID:    ue.LocalS11TEID,
			SGWS11TEID:    ue.SGWC_TEID,
			SGWS11IP:      ipString(ue.SGWC_IP),
			PGWIP:         ipString(s.pgwIP),
			SessionState:  sessionState,
			RecoveryState: recoveryState,
			UpdatedAt:     now,
		}
		if ue.UEIPv4 != nil {
			sess.UEIPv4 = ue.UEIPv4.String()
		}
		if ue.UEIPv6 != nil {
			sess.UEIPv6 = ue.UEIPv6.String()
			sess.IPv6PrefixLength = ue.IPv6PrefixLength
		}
		if sess.SGWS11IP == "" {
			sess.SGWS11IP = hostOnly(ue.SGWAddress)
		}
		summary := recoveryBearerSummary{
			DefaultEBI: ue.DefaultEBI, SGWS1UTEID: ue.SGWU_TEID, SGWS1UIP: ipString(ue.SGWU_IP),
			ENBS1UTEID: ue.ENBU_TEID, ENBS1UIP: ipString(ue.ENBU_IP),
		}
		for _, pdn := range ue.PDNs {
			if pdn == nil || pdn.APN == "" {
				continue
			}
			pdnType := pdn.NetworkPDNType
			if pdnType == 0 {
				pdnType = pdn.PDNType
			}
			snapshot := recoveryPDNSnapshot{
				APN: pdn.APN, PDNType: recoveryPDNType(pdnType, pdn.UEIPv4, pdn.UEIPv6),
				IMSIPv6Allowed:   pdn.IMSIPv6Allowed,
				RequestedPDNType: pdn.RequestedPDNType, SubscribedPDNType: pdn.SubscribedPDNType,
				SubscribedPDNTypePolicy: pdn.SubscribedPDNTypePolicy, NetworkPDNType: pdn.NetworkPDNType,
				UEIPv4: ipString(pdn.UEIPv4), UEIPv6: ipString(pdn.UEIPv6), IPv6PrefixLength: pdn.IPv6PrefixLength,
				DefaultEBI: pdn.DefaultEBI, LocalS11TEID: pdn.LocalS11TEID, SGWS11TEID: pdn.SGWC_TEID,
				ConfirmedPGWControl: ipString(pdn.ConfirmedPGWControl), ConfirmedPGWTEID: pdn.ConfirmedPGWTEID,
				ConfirmedPGWUser: ipString(pdn.ConfirmedPGWUser), ConfirmedPGWUserTEID: pdn.ConfirmedPGWUserTEID,
				APNRestriction: pdn.APNRestriction, SelectionMode: pdn.SelectionMode,
				SGWS11IP: ipString(pdn.SGWC_IP), QCI: pdn.QCI, APNAMBRDown: pdn.APNAMBRDown, APNAMBRUp: pdn.APNAMBRUp,
			}
			if pdn.APN == sess.APN && pdn.ConfirmedPGWTEID != 0 && pdn.ConfirmedPGWControl.IsGlobalUnicast() {
				sess.PGWIP, sess.PGWTEID = snapshot.ConfirmedPGWControl, snapshot.ConfirmedPGWTEID
			}
			if snapshot.SGWS11IP == "" {
				snapshot.SGWS11IP = hostOnly(pdn.SGWAddress)
			}
			summary.PDNs = append(summary.PDNs, snapshot)
		}
		sort.Slice(summary.PDNs, func(i, j int) bool { return summary.PDNs[i].APN < summary.PDNs[j].APN })
		// The summary contains only strings and numeric fields, so JSON encoding
		// cannot fail. Keeping this alongside the primary row gives an atomic
		// snapshot of mixed IPv4/IPv6 PDNs without reviving older APN rows.
		encoded, _ := json.Marshal(summary)
		sess.BearerSummaryJSON = string(encoded)
		if recoveryState == models.RecoveryStateStaleAfterRestart {
			sess.StaleAt = &now
		}
	}
	return rec, sess
}

func recoveryPDNType(pdnType uint8, ipv4, ipv6 net.IP) uint8 {
	if pdnType >= gtpv2.PDNTypeIPv4 && pdnType <= gtpv2.PDNTypeIPv4v6 {
		return pdnType
	}
	if ipv6.To16() != nil && ipv6.To4() == nil {
		if ipv4.To4() != nil {
			return gtpv2.PDNTypeIPv4v6
		}
		return gtpv2.PDNTypeIPv6
	}
	return gtpv2.PDNTypeIPv4
}

func recoveryPDNTypeName(pdnType uint8, ipv4, ipv6 net.IP) string {
	switch recoveryPDNType(pdnType, ipv4, ipv6) {
	case gtpv2.PDNTypeIPv6:
		return "IPv6"
	case gtpv2.PDNTypeIPv4v6:
		return "IPv4v6"
	default:
		return "IPv4"
	}
}

func decodePLMNFields(plmn [3]byte) (string, string) {
	mcc, mnc, err := ies.DecodePLMN(plmn[:])
	if err != nil {
		return hex.EncodeToString(plmn[:]), ""
	}
	return mcc, mnc
}

func ipString(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func hostOnly(addr string) string {
	for i := 0; i < len(addr); i++ {
		if addr[i] == ':' {
			return addr[:i]
		}
	}
	return addr
}
