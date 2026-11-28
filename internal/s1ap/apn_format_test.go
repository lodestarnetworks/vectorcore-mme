// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"testing"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/plmn"
)

func TestAPNForNASCanonicalizesIMSServiceSelection(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "311", MNC: "435"}}
	if got, want := srv.apnForNAS("ims", plmn.PLMN{}), "ims.mnc435.mcc311.gprs"; got != want {
		t.Fatalf("apnForNAS() = %q, want %q", got, want)
	}
}

func TestAPNForNASPreservesQualifiedAPN(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "311", MNC: "435"}}
	if got, want := srv.apnForNAS("ims.mnc435.mcc311.gprs", plmn.PLMN{MCC: "001", MNC: "02"}), "ims.mnc435.mcc311.gprs"; got != want {
		t.Fatalf("apnForNAS() = %q, want %q", got, want)
	}
}

func TestAPNForNASPreservesServiceSelectionAPNs(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "311", MNC: "435"}}
	if got, want := srv.apnForNAS("internet", plmn.PLMN{MCC: "001", MNC: "02"}), "internet"; got != want {
		t.Fatalf("apnForNAS() = %q, want %q", got, want)
	}
}

func TestAPNForNASCanonicalizesIMSCaseInsensitively(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "311", MNC: "435"}}
	if got, want := srv.apnForNAS("IMS", plmn.PLMN{}), "ims.mnc435.mcc311.gprs"; got != want {
		t.Fatalf("apnForNAS() = %q, want %q", got, want)
	}
}

func TestAPNForIMSDefaultBearerNASPreservesPresentationOnly(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "311", MNC: "435"}}
	if got, want := srv.apnForNAS("ims", plmn.PLMN{}), "ims.mnc435.mcc311.gprs"; got != want {
		t.Fatalf("normalized NAS APN = %q, want %q", got, want)
	}
	if got, want := srv.apnForIMSDefaultBearerNAS("ims", plmn.PLMN{}), "IMS.mnc435.mcc311.gprs"; got != want {
		t.Fatalf("IMS default NAS presentation = %q, want %q", got, want)
	}
	if got, want := srv.apnForIMSDefaultBearerNAS("internet", plmn.PLMN{MCC: "001", MNC: "02"}), "internet"; got != want {
		t.Fatalf("non-IMS NAS presentation = %q, want %q", got, want)
	}
}

func TestAPNForNASUsesVerifiedRoamingHPLMN(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "001", MNC: "03"}}
	home := plmn.PLMN{MCC: "001", MNC: "02"}
	if got, want := srv.apnForNAS("ims", home), "ims.mnc002.mcc001.gprs"; got != want {
		t.Fatalf("roaming NAS APN = %q, want %q", got, want)
	}
	if got, want := srv.apnForIMSDefaultBearerNAS("ims", home), "IMS.mnc002.mcc001.gprs"; got != want {
		t.Fatalf("roaming IMS NAS presentation = %q, want %q", got, want)
	}
}

func TestAPNForNASInvalidHPLMNFallsBackToNFPLMN(t *testing.T) {
	srv := &Server{nfCfg: config.NFConfig{MCC: "001", MNC: "03"}}
	if got, want := srv.apnForNAS("ims", plmn.PLMN{MCC: "90", MNC: "7"}), "ims.mnc003.mcc001.gprs"; got != want {
		t.Fatalf("fallback NAS APN = %q, want %q", got, want)
	}
}
