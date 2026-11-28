// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/repository"
	"github.com/vectorcore/mme/internal/uecontext"
)

// recoverUEFromStore is the lazy recovery loader: it is called only after an
// in-memory GUTI lookup misses, which after a restart is the normal case for
// every UE that was MM-REGISTERED / ECM-IDLE before the process restarted.
// It rehydrates just enough of the persisted snapshot to let the TAU or
// Service Request that triggered the lookup be evaluated against a real
// context instead of forcing a full re-attach: identity, NAS security
// context, and reachability timers. Data-plane bearer state (SGW/eNB U-plane
// TEIDs) is deliberately left unset — those bindings do not survive an MME
// restart and must be re-established fresh via ICS/Modify Bearer regardless.
//
// Returns (nil, false) if the record does not exist, is not eligible for
// recovery (the UE was explicitly detached or its cleanup already
// completed), or the reconstructed context lost a race against another
// recovery for the same IMSI.
func (s *Server) recoverUEFromStore(gutiStr string) (*uecontext.Context, bool) {
	if !s.recoveryPersistent || s.store == nil || gutiStr == "" {
		return nil, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rec, err := s.store.GetUERecoveryByGUTI(ctx, gutiStr)
	if err != nil {
		if err != repository.ErrNotFound {
			s.log.Warn("s1ap: recovery lookup by GUTI failed", zap.String("guti", gutiStr), zap.Error(err))
		}
		return nil, false
	}
	if !recoveryEligible(rec.RecoveryState) {
		return nil, false
	}
	if rec.IMSI == "" {
		return nil, false
	}
	if _, ok := s.ueManager.GetByIMSI(rec.IMSI); ok {
		// Already recovered (or freshly attached) by a racing goroutine.
		return nil, false
	}

	guti, err := uecontext.DeserialiseGUTI(rec.CurrentGUTI)
	if err != nil {
		s.log.Warn("s1ap: recovery record has unparsable GUTI", zap.String("imsi", rec.IMSI), zap.Error(err))
		return nil, false
	}

	var sess *models.SessionRecoveryRecord
	if sessions, err := s.store.ListSessionRecoveryRecords(ctx, rec.IMSI); err != nil {
		s.log.Warn("s1ap: failed to load session recovery records", zap.String("imsi", rec.IMSI), zap.Error(err))
	} else if len(sessions) > 0 {
		sess = &sessions[0] // most recently updated, per store ordering
	}
	var recoveredPDNs []*uecontext.PDNContext
	if sess != nil {
		recoveredPDNs = recoveryPDNsFromRecord(sess)
		for index, pdn := range recoveredPDNs {
			if ipv4OnlyIMSService(pdn.APN, pdn.QCI) && pdnHasIPv6(pdn) &&
				(index == 0 || !recoverableIMSIPv6(pdn)) {
				s.log.Warn("s1ap: refusing recovery of IPv6 IMS/VoLTE session")
				return nil, false
			}
		}
	}

	ue := s.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = rec.IMSI
	ue.IMEI = rec.IMEISV
	ue.MSISDN = rec.MSISDN
	ue.GUTI = guti
	ue.KASME = append([]byte(nil), rec.KASME...)
	ue.NASKSI = rec.NASKSI
	ue.ULNASCount = security.NASCount(rec.UplinkNASCount)
	ue.DLNASCount = security.NASCount(rec.DownlinkNASCount)
	if err := ue.ActivateSecurityContext(rec.NASIntegrityAlg, rec.NASCipheringAlg); err != nil {
		ue.Unlock()
		s.removeUEContext(ue)
		s.log.Warn("s1ap: recovery: failed to derive NAS keys", zap.String("imsi", rec.IMSI), zap.Error(err))
		return nil, false
	}
	if sess != nil {
		for i, pdn := range recoveredPDNs {
			if i == 0 {
				ue.APN = pdn.APN
				ue.DefaultEBI = pdn.DefaultEBI
				ue.LocalS11TEID = pdn.LocalS11TEID
				ue.SGWC_TEID = pdn.SGWC_TEID
				ue.SGWAddress = pdn.SGWAddress
				ue.SGWC_IP = append(net.IP(nil), pdn.SGWC_IP...)
				ue.UEIPv4 = append(net.IP(nil), pdn.UEIPv4...)
				ue.UEIPv6 = append(net.IP(nil), pdn.UEIPv6...)
				ue.IPv6PrefixLength = pdn.IPv6PrefixLength
				ue.NetworkPDNType = pdn.NetworkPDNType
			}
			if publishErr := s.installS11PDNLocked(ue, pdn.APN, pdn); publishErr != nil {
				ue.Unlock()
				s.removeUEContext(ue)
				s.log.Error("s1ap: recovery S11 owner collision; record rejected",
					zap.String("imsi", rec.IMSI), zap.String("peer", pdn.SGWAddress),
					zap.Uint32("local_teid", pdn.LocalS11TEID), zap.Error(publishErr))
				return nil, false
			}
		}
	}
	ue.SetEMMState(emm.StateRegistered)
	ue.SetECMState(emm.ECMIdle)
	if s.operCfg.EMMInformation.Enabled && s.operCfg.EMMInformation.SendAfterAttach {
		// The pre-restart MME may never have delivered the newly-enabled
		// operator name. Arm one catch-up delivery for the first safe S1-active
		// NAS event; this state is intentionally runtime-only.
		ue.AttachEMMInformationState = uecontext.AttachEMMInformationPending
		ue.AttachEMMInformationTrigger = "recovery"
	}
	mmeID := ue.MMEUES1APID
	ue.Unlock()

	s.ueManager.Register(ue)
	// A racing recovery (or fresh attach) may have registered this IMSI
	// between the check above and Register(); the loser yields.
	if winner, ok := s.ueManager.GetByIMSI(rec.IMSI); !ok || winner != ue {
		s.removeUEContext(ue)
		return nil, false
	}

	s.RestoreReachability(ue, *rec)

	s.log.Info("s1ap: recovered UE context from persisted store",
		zap.Uint32("mme_ue_id", mmeID), zap.String("imsi", rec.IMSI), zap.String("guti", gutiStr),
		zap.String("recovery_state", rec.RecoveryState))
	return ue, true
}

func recoveryPDNsFromRecord(sess *models.SessionRecoveryRecord) []*uecontext.PDNContext {
	primary := recoveryPDNSnapshot{
		APN: sess.APN, DefaultEBI: sess.DefaultEBI, LocalS11TEID: sess.MMES11TEID,
		SGWS11TEID: sess.SGWS11TEID, SGWS11IP: sess.SGWS11IP,
		UEIPv4: sess.UEIPv4, UEIPv6: sess.UEIPv6, IPv6PrefixLength: sess.IPv6PrefixLength,
	}
	switch strings.ToLower(sess.PDNType) {
	case "ipv4":
		primary.PDNType = gtpv2.PDNTypeIPv4
	case "ipv6":
		primary.PDNType = gtpv2.PDNTypeIPv6
	case "ipv4v6":
		primary.PDNType = gtpv2.PDNTypeIPv4v6
	}
	var summary recoveryBearerSummary
	if err := json.Unmarshal([]byte(sess.BearerSummaryJSON), &summary); err != nil {
		summary = recoveryBearerSummary{}
	}
	for _, snapshot := range summary.PDNs {
		if snapshot.APN == primary.APN {
			primary = snapshot
			break
		}
	}
	pdns := []*uecontext.PDNContext{recoveryPDNFromSnapshot(primary)}
	seen := map[string]bool{primary.APN: true}
	for _, snapshot := range summary.PDNs {
		if snapshot.APN == "" || seen[snapshot.APN] {
			continue
		}
		pdns = append(pdns, recoveryPDNFromSnapshot(snapshot))
		seen[snapshot.APN] = true
	}
	return pdns
}

func recoveryPDNFromSnapshot(snapshot recoveryPDNSnapshot) *uecontext.PDNContext {
	ipv4, ipv6 := net.ParseIP(snapshot.UEIPv4).To4(), net.ParseIP(snapshot.UEIPv6)
	if ipv6.To4() != nil || snapshot.IPv6PrefixLength > 128 {
		ipv6 = nil
	}
	pdnType := recoveryPDNType(snapshot.PDNType, ipv4, ipv6)
	if pdnType == gtpv2.PDNTypeIPv4 {
		ipv6 = nil
	} else if pdnType == gtpv2.PDNTypeIPv6 {
		ipv4 = nil
	}
	pdn := &uecontext.PDNContext{
		APN: snapshot.APN, DefaultEBI: snapshot.DefaultEBI,
		IMSIPv6Allowed: snapshot.IMSIPv6Allowed,
		PDNType:        pdnType, NetworkPDNType: pdnType,
		RequestedPDNType: snapshot.RequestedPDNType, SubscribedPDNType: snapshot.SubscribedPDNType,
		SubscribedPDNTypePolicy: snapshot.SubscribedPDNTypePolicy,
		LocalS11TEID:            snapshot.LocalS11TEID, SGWAddress: recoveryS11Endpoint(snapshot.SGWS11IP),
		SGWC_TEID: snapshot.SGWS11TEID, UEIPv4: append(net.IP(nil), ipv4...), UEIPv6: append(net.IP(nil), ipv6...),
		QCI: snapshot.QCI, APNAMBRDown: snapshot.APNAMBRDown, APNAMBRUp: snapshot.APNAMBRUp,
		State: "recovered-s11-session", LastSuccessfulS11Procedure: "recovery-loader",
	}
	// Older rows held only a configured PGW address. Restore each tunnel
	// exclusively from a complete per-PDN pair recorded after acceptance.
	pdn.ConfirmedPGWControl, pdn.ConfirmedPGWTEID = confirmedPDNEndpoint(net.ParseIP(snapshot.ConfirmedPGWControl), snapshot.ConfirmedPGWTEID)
	pdn.ConfirmedPGWUser, pdn.ConfirmedPGWUserTEID = confirmedPDNEndpoint(net.ParseIP(snapshot.ConfirmedPGWUser), snapshot.ConfirmedPGWUserTEID)
	pdn.APNRestriction, pdn.SelectionMode = snapshot.APNRestriction, snapshot.SelectionMode
	if ipv6 != nil {
		pdn.IPv6PrefixLength = snapshot.IPv6PrefixLength
	}
	if host, _, err := net.SplitHostPort(pdn.SGWAddress); err == nil {
		pdn.SGWC_IP = net.ParseIP(host)
	} else {
		pdn.SGWC_IP = net.ParseIP(snapshot.SGWS11IP)
	}
	return pdn
}

// Only an exact, previously admitted secondary IMS PDN can survive a restart.
// Historical rows carry no admission marker and establish a fresh PDN instead.
func recoverableIMSIPv6(pdn *uecontext.PDNContext) bool {
	if voiceBearerRequiresIPv4ForPDN(pdn, 5) || pdn.RequestedPDNType != pdn.NetworkPDNType ||
		pdn.SubscribedPDNType != pdn.NetworkPDNType || pdn.IPv6PrefixLength != 64 ||
		!pdn.UEIPv6.IsGlobalUnicast() || pdn.LocalS11TEID == 0 || pdn.SGWC_TEID == 0 ||
		pdn.DefaultEBI < 5 || pdn.DefaultEBI > 15 || pdn.SGWC_IP.To4() == nil {
		return false
	}
	return pdn.NetworkPDNType == gtpv2.PDNTypeIPv4v6 && pdn.SubscribedPDNTypePolicy == 2 && pdn.UEIPv4.IsGlobalUnicast() ||
		pdn.NetworkPDNType == gtpv2.PDNTypeIPv6 && pdn.SubscribedPDNTypePolicy == 1
}

// recoveryS11Endpoint converts the host-only value stored in sgw_s11_ip back
// into the UDP endpoint required by the S11 client. Recovery records
// deliberately persist an IP address rather than a socket address, so copying
// the field verbatim leaves stale-session cleanup unable to send its DSR.
// Already-qualified endpoints are retained for compatibility with manually
// populated or future records.
func recoveryS11Endpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(raw); err == nil && host != "" && port != "" {
		return net.JoinHostPort(host, port)
	}
	ipText := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	if ip := net.ParseIP(ipText); ip != nil {
		return net.JoinHostPort(ip.String(), "2123")
	}
	if !strings.Contains(raw, ":") {
		return net.JoinHostPort(raw, "2123")
	}
	return raw
}

func recoveryEligible(state string) bool {
	switch state {
	case models.RecoveryStateDetached, models.RecoveryStateExpired, models.RecoveryStateCleanedUp:
		return false
	default:
		return true
	}
}
