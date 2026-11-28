// Modified for the Lodestar Networks distribution of VectorCore MME.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func validStrictInventoryBody(t *testing.T) []byte {
	t.Helper()
	recorder := httptest.NewRecorder()
	writeOpenAPIInventory(recorder, []sessionView{{
		SessionID: "session-sensitive-id", IMSI: "001020000954043", APN: "ims-sensitive",
		State: "active", SGWS11TEID: "0x12345678", MMEControlTEID: "0x0000000b",
		Bearers: []bearerView{{EBI: 6, Type: "default"}},
	}})
	var document map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	session := document["sessions"].([]any)[0].(map[string]any)
	session["$schema"] = "http://127.0.0.1:18080/schemas/SessionView.json"
	session["pfcp_sgwu_addr"] = "127.0.0.4"
	session["pfcp_sgwu_name"] = "sgwu-one"
	bearer := session["bearers"].([]any)[0].(map[string]any)
	bearer["inactive_since"] = "2026-09-04T11:00:00Z"
	bearer["last_control_activity_at"] = "2026-09-04T11:01:00.123Z"
	bearer["last_user_plane_activity_at"] = "2026-09-04T11:02:00Z"
	bearer["last_activity_source"] = "gtpu"
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func mutateStrictInventoryBody(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(validStrictInventoryBody(t), &document); err != nil {
		t.Fatal(err)
	}
	mutate(document)
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestDecodeInventoryAcceptsAuthoritativeNonemptySchema(t *testing.T) {
	inventory, err := decodeInventory(validStrictInventoryBody(t))
	if err != nil {
		t.Fatal(err)
	}
	if inventory.Total != 1 || len(inventory.Sessions) != 1 || len(inventory.Sessions[0].Bearers) != 1 {
		t.Fatalf("decoded inventory = %+v", inventory)
	}
}

func TestDecodeInventoryAcceptsOptionalLTEPDNTypeWithoutChangingTargets(t *testing.T) {
	legacy, err := decodeInventory(validStrictInventoryBody(t))
	if err != nil {
		t.Fatal(err)
	}
	wantTargets, err := validateInventory(legacy, 16)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{name: "legacy-absent"},
		{name: "ipv4", value: 1},
		{name: "ipv6", value: 2},
		{name: "ipv4v6", value: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := mutateStrictInventoryBody(t, func(doc map[string]any) {
				if tc.value != nil {
					doc["sessions"].([]any)[0].(map[string]any)["pdn_type"] = tc.value
				}
			})
			inventory, err := decodeInventory(body)
			if err != nil {
				t.Fatal(err)
			}
			targets, err := validateInventory(inventory, 16)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(targets, wantTargets) {
				t.Fatal("optional PDN type changed exact session cleanup targets")
			}
		})
	}
}

func TestDecodeInventoryRejectsInvalidOptionalLTEPDNType(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
	}{
		{name: "null", value: nil},
		{name: "zero", value: 0},
		{name: "negative", value: -1},
		{name: "unsupported", value: 4},
		{name: "too-large", value: json.Number("9223372036854775808")},
		{name: "string", value: "1"},
		{name: "boolean", value: true},
		{name: "fraction", value: 1.5},
		{name: "decimal-notation", value: json.Number("1.0")},
		{name: "array", value: []any{1}},
		{name: "object", value: map[string]any{"value": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := mutateStrictInventoryBody(t, func(doc map[string]any) {
				doc["sessions"].([]any)[0].(map[string]any)["pdn_type"] = tc.value
			})
			if _, err := decodeInventory(body); err == nil {
				t.Fatal("invalid optional PDN type decoded successfully")
			}
		})
	}
}

func TestDecodeInventoryFailsClosedOnSchemaDriftAndIncompleteEnumeration(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "missing-schema", mutate: func(doc map[string]any) { delete(doc, "$schema") }},
		{name: "wrong-schema", mutate: func(doc map[string]any) { doc["$schema"] = "other" }},
		{name: "missing-sessions", mutate: func(doc map[string]any) { delete(doc, "sessions") }},
		{name: "null-sessions", mutate: func(doc map[string]any) { doc["sessions"] = nil }},
		{name: "missing-total", mutate: func(doc map[string]any) { delete(doc, "total") }},
		{name: "total-mismatch", mutate: func(doc map[string]any) { doc["total"] = 2 }},
		{name: "extra-top-key", mutate: func(doc map[string]any) { doc["future"] = true }},
		{name: "extra-session-key", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["future"] = true
		}},
		{name: "missing-session-key", mutate: func(doc map[string]any) {
			delete(doc["sessions"].([]any)[0].(map[string]any), "mme_control_teid")
		}},
		{name: "wrong-session-primitive", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["rat_type"] = "six"
		}},
		{name: "null-optional-session-string", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["pfcp_sgwu_addr"] = nil
		}},
		{name: "bearer-count-mismatch", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["bearer_count"] = 2
		}},
		{name: "null-bearers", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["bearers"] = nil
		}},
		{name: "extra-bearer-key", mutate: func(doc map[string]any) {
			session := doc["sessions"].([]any)[0].(map[string]any)
			session["bearers"].([]any)[0].(map[string]any)["future"] = true
		}},
		{name: "missing-bearer-key", mutate: func(doc map[string]any) {
			session := doc["sessions"].([]any)[0].(map[string]any)
			delete(session["bearers"].([]any)[0].(map[string]any), "cleanup_eligible")
		}},
		{name: "wrong-bearer-primitive", mutate: func(doc map[string]any) {
			session := doc["sessions"].([]any)[0].(map[string]any)
			session["bearers"].([]any)[0].(map[string]any)["ebi"] = "6"
		}},
		{name: "null-optional-bearer-string", mutate: func(doc map[string]any) {
			session := doc["sessions"].([]any)[0].(map[string]any)
			session["bearers"].([]any)[0].(map[string]any)["inactive_since"] = nil
		}},
		{name: "usage-report-count-mismatch", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["secondary_rat_usage_report_count"] = 1
		}},
		{name: "null-usage-reports", mutate: func(doc map[string]any) {
			doc["sessions"].([]any)[0].(map[string]any)["secondary_rat_usage_data_reports"] = nil
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeInventory(mutateStrictInventoryBody(t, tc.mutate)); err == nil {
				t.Fatal("malformed inventory decoded successfully")
			}
		})
	}
	if _, err := decodeInventory(append(validStrictInventoryBody(t), []byte(` {"trailing":true}`)...)); err == nil {
		t.Fatal("inventory with a second JSON value decoded successfully")
	}
}

func TestGetInventoryBoundsBodyAndRejectsRedirects(t *testing.T) {
	t.Run("oversized", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte{' '}, maxInventoryBodyBytes+1))
		}))
		defer server.Close()
		if _, err := getInventory(context.Background(), server.URL, time.Second); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("getInventory error = %v, want body-limit rejection", err)
		}
	})

	t.Run("redirect", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(validStrictInventoryBody(t))
		}))
		defer target.Close()
		redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redirect.Close()
		if _, err := getInventory(context.Background(), redirect.URL, time.Second); err == nil || !strings.Contains(err.Error(), "redirect rejected") {
			t.Fatalf("getInventory error = %v, want redirect rejection", err)
		}
	})
}

func TestGetInventoryNeverUsesEnvironmentProxy(t *testing.T) {
	var proxyCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		proxyCalls.Add(1)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	_, _ = getInventory(context.Background(), "http://192.0.2.1:1/sessions", 30*time.Millisecond)
	if calls := proxyCalls.Load(); calls != 0 {
		t.Fatalf("inventory request used environment proxy %d time(s)", calls)
	}
}

func TestRunOutputAndErrorsRedactSessionIdentifiers(t *testing.T) {
	body := validStrictInventoryBody(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer server.Close()
	var out bytes.Buffer
	err := run(context.Background(), options{
		inventoryURL: server.URL, attempts: 1, timeout: time.Second,
		verifyFor: time.Second, quietFor: time.Second, maxSessions: 16,
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	combined := out.String() + " " + errorString(err)
	for _, secret := range []string{
		"session-sensitive-id", "001020000954043", "ims-sensitive",
		"0x12345678", "0x0000000b", `"ebi"`, `"linked_ebi"`,
	} {
		if strings.Contains(combined, secret) {
			t.Fatalf("drain output/error exposed sensitive inventory value %q: %s", secret, combined)
		}
	}

	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAPIInventory(w, nil)
	}))
	defer empty.Close()
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	bindAddress := probe.LocalAddr().String()
	_ = probe.Close()
	const peerAddress = "127.0.0.1:9"
	out.Reset()
	err = run(context.Background(), options{
		inventoryURL: empty.URL, bindAddress: bindAddress, peerAddress: peerAddress,
		attempts: 1, timeout: time.Second, verifyFor: time.Second,
		quietFor: time.Millisecond, maxSessions: 16, execute: true,
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{bindAddress, peerAddress, empty.URL} {
		if strings.Contains(out.String(), address) {
			t.Fatalf("drain output exposed network address %q: %s", address, out.String())
		}
	}
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
