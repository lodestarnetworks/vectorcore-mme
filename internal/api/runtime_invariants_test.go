// Modified for the Lodestar Networks distribution of VectorCore MME.

package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/api"
	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/uecontext"
)

type fakeRuntimeInvariantProvider struct {
	snapshot api.RuntimeInvariantSnapshot
	coherent bool
}

func (f fakeRuntimeInvariantProvider) RuntimeInvariantSnapshot() (api.RuntimeInvariantSnapshot, bool) {
	return f.snapshot, f.coherent
}

func newRuntimeInvariantServer(provider api.RuntimeInvariantProvider) *api.Server {
	srv := api.New(
		config.APIConfig{BindAddress: "127.0.0.1", BindPort: 8080},
		config.NFConfig{},
		config.OperatorConfig{},
		nil,
		nil,
		uecontext.NewManager(),
		stubDiamStatus{},
		zap.NewNop(),
	)
	if provider != nil {
		srv.SetRuntimeInvariantProvider(provider)
	}
	return srv
}

func validRuntimeInvariantSnapshot() api.RuntimeInvariantSnapshot {
	return api.RuntimeInvariantSnapshot{
		Manager: api.ManagerInvariantSnapshot{
			Generation:      1,
			PrimaryContexts: 2,
			IMSIEntries:     2,
			GUTIEntries:     2,
		},
		S1AP: api.S1APInvariantSnapshot{Generation: 1},
		S11:  api.S11InvariantSnapshot{Generation: 1},
		S6A:  api.S6AInvariantSnapshot{Generation: 1},
	}
}

func getRuntimeInvariants(t *testing.T, srv *api.Server) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/oam/runtime-invariants", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

func TestRuntimeInvariantsUnavailableFailsClosed(t *testing.T) {
	tests := []struct {
		name     string
		provider api.RuntimeInvariantProvider
	}{
		{name: "nil provider"},
		{
			name: "unstable provider",
			provider: fakeRuntimeInvariantProvider{
				snapshot: validRuntimeInvariantSnapshot(),
				coherent: false,
			},
		},
		{
			name: "zero generation",
			provider: fakeRuntimeInvariantProvider{
				snapshot: func() api.RuntimeInvariantSnapshot {
					s := validRuntimeInvariantSnapshot()
					s.S1AP.Generation = 0
					return s
				}(),
				coherent: true,
			},
		},
		{
			name: "zero S6a generation",
			provider: fakeRuntimeInvariantProvider{
				snapshot: func() api.RuntimeInvariantSnapshot {
					s := validRuntimeInvariantSnapshot()
					s.S6A.Generation = 0
					return s
				}(),
				coherent: true,
			},
		},
		{
			name: "negative count",
			provider: fakeRuntimeInvariantProvider{
				snapshot: func() api.RuntimeInvariantSnapshot {
					s := validRuntimeInvariantSnapshot()
					s.S11.PendingCSR = -1
					return s
				}(),
				coherent: true,
			},
		},
		{
			name: "inconsistent lifetime lease total",
			provider: fakeRuntimeInvariantProvider{
				snapshot: func() api.RuntimeInvariantSnapshot {
					s := validRuntimeInvariantSnapshot()
					s.Manager.ActiveLifetimeLeases = 1
					return s
				}(),
				coherent: true,
			},
		},
		{
			name: "S6a request without timer",
			provider: fakeRuntimeInvariantProvider{
				snapshot: func() api.RuntimeInvariantSnapshot {
					s := validRuntimeInvariantSnapshot()
					s.S6A.PendingAIR = 1
					s.S6A.ActiveOwnerLeases = 1
					return s
				}(),
				coherent: true,
			},
		},
		{
			name: "S6a operation without owner lease",
			provider: fakeRuntimeInvariantProvider{
				snapshot: func() api.RuntimeInvariantSnapshot {
					s := validRuntimeInvariantSnapshot()
					s.S6A.PendingULR = 1
					s.S6A.ActiveRequestTimers = 1
					return s
				}(),
				coherent: true,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := getRuntimeInvariants(t, newRuntimeInvariantServer(tc.provider))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestRuntimeInvariantsExactSchemaAndQuiescence(t *testing.T) {
	snapshot := validRuntimeInvariantSnapshot()
	// These are process-life diagnostics, not live operation ownership.
	snapshot.S1AP.TemporaryReleaseTombstones = 3
	snapshot.S1AP.DuplicatePartialResetOwnerEvents = 7
	w := getRuntimeInvariants(t, newRuntimeInvariantServer(fakeRuntimeInvariantProvider{
		snapshot: snapshot,
		coherent: true,
	}))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	assertJSONKeys(t, body, []string{"$schema", "coherent", "manager", "quiescent", "s1ap", "s11", "s6a", "schema"})
	assertJSONKeys(t, objectAt(t, body, "manager"), jsonTags(reflect.TypeOf(api.ManagerInvariantSnapshot{})))
	assertJSONKeys(t, objectAt(t, body, "s1ap"), jsonTags(reflect.TypeOf(api.S1APInvariantSnapshot{})))
	assertJSONKeys(t, objectAt(t, body, "s11"), jsonTags(reflect.TypeOf(api.S11InvariantSnapshot{})))
	assertJSONKeys(t, objectAt(t, body, "s6a"), jsonTags(reflect.TypeOf(api.S6AInvariantSnapshot{})))

	if body["schema"] != "lodestar-mme-runtime-invariants/v1" {
		t.Fatalf("schema = %v", body["schema"])
	}
	if body["coherent"] != true || body["quiescent"] != true {
		t.Fatalf("coherent/quiescent = %v/%v", body["coherent"], body["quiescent"])
	}
	if objectAt(t, body, "s1ap")["temporary_release_tombstones"] != float64(3) ||
		objectAt(t, body, "s1ap")["duplicate_partial_reset_owner_events"] != float64(7) {
		t.Fatalf("diagnostic counters missing: %v", objectAt(t, body, "s1ap"))
	}
}

func TestRuntimeInvariantsEveryLiveGaugePreventsQuiescence(t *testing.T) {
	type liveGauge struct {
		name   string
		mutate func(*api.RuntimeInvariantSnapshot)
	}
	var gauges []liveGauge

	managerType := reflect.TypeOf(api.ManagerInvariantSnapshot{})
	for i := 0; i < managerType.NumField(); i++ {
		field := managerType.Field(i)
		if field.Name == "Generation" || field.Name == "PrimaryContexts" ||
			field.Name == "IMSIEntries" || field.Name == "GUTIEntries" ||
			field.Name == "ActiveLifetimeLeases" {
			continue
		}
		fieldIndex := i
		gauges = append(gauges, liveGauge{name: "manager." + field.Tag.Get("json"), mutate: func(s *api.RuntimeInvariantSnapshot) {
			value := reflect.ValueOf(&s.Manager).Elem()
			value.Field(fieldIndex).SetInt(1)
			if field.Name == "ActiveCancellableLeases" || field.Name == "ActiveOperationLeases" {
				s.Manager.ActiveLifetimeLeases = 1
			}
		}})
	}

	s1Type := reflect.TypeOf(api.S1APInvariantSnapshot{})
	for i := 0; i < s1Type.NumField(); i++ {
		field := s1Type.Field(i)
		if field.Name == "Generation" || field.Name == "TemporaryReleaseTombstones" ||
			field.Name == "DuplicatePartialResetOwnerEvents" {
			continue
		}
		fieldIndex := i
		gauges = append(gauges, liveGauge{name: "s1ap." + field.Tag.Get("json"), mutate: func(s *api.RuntimeInvariantSnapshot) {
			reflect.ValueOf(&s.S1AP).Elem().Field(fieldIndex).SetInt(1)
			switch field.Name {
			case "ObsoleteS1Releases":
				s.S1AP.ActiveObsoleteReleaseTimers = 1
			case "ActiveObsoleteReleaseTimers", "ActiveObsoleteReleaseDispatches":
				s.S1AP.ObsoleteS1Releases = 1
			}
		}})
	}

	s11Type := reflect.TypeOf(api.S11InvariantSnapshot{})
	for i := 0; i < s11Type.NumField(); i++ {
		field := s11Type.Field(i)
		if field.Name == "Generation" {
			continue
		}
		fieldIndex := i
		gauges = append(gauges, liveGauge{name: "s11." + field.Tag.Get("json"), mutate: func(s *api.RuntimeInvariantSnapshot) {
			reflect.ValueOf(&s.S11).Elem().Field(fieldIndex).SetInt(1)
		}})
	}

	s6aType := reflect.TypeOf(api.S6AInvariantSnapshot{})
	for i := 0; i < s6aType.NumField(); i++ {
		field := s6aType.Field(i)
		if field.Name == "Generation" {
			continue
		}
		fieldIndex := i
		gauges = append(gauges, liveGauge{name: "s6a." + field.Tag.Get("json"), mutate: func(s *api.RuntimeInvariantSnapshot) {
			value := reflect.ValueOf(&s.S6A).Elem()
			value.Field(fieldIndex).SetInt(1)
			switch field.Name {
			case "PendingAIR", "PendingULR", "PendingECR":
				s.S6A.ActiveRequestTimers = 1
				s.S6A.ActiveOwnerLeases = 1
			case "ActiveRequestTimers":
				s.S6A.PendingAIR = 1
				s.S6A.ActiveOwnerLeases = 1
			case "ActiveAnswerCallbacks", "ActiveTimeoutCallbacks":
				s.S6A.ActiveOwnerLeases = 1
			case "ActiveOwnerLeases":
				s.S6A.PendingAIR = 1
				s.S6A.ActiveRequestTimers = 1
			}
		}})
	}

	for _, gauge := range gauges {
		t.Run(gauge.name, func(t *testing.T) {
			snapshot := validRuntimeInvariantSnapshot()
			gauge.mutate(&snapshot)
			w := getRuntimeInvariants(t, newRuntimeInvariantServer(fakeRuntimeInvariantProvider{
				snapshot: snapshot,
				coherent: true,
			}))
			if w.Code != http.StatusOK {
				t.Fatalf("expected valid 200 response, got %d: %s", w.Code, w.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if body["quiescent"] != false {
				t.Fatalf("%s did not prevent quiescence: %s", gauge.name, w.Body.String())
			}
		})
	}
}

func objectAt(t *testing.T, body map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := body[key].(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object: %#v", key, body[key])
	}
	return value
}

func jsonTags(typ reflect.Type) []string {
	keys := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		keys = append(keys, typ.Field(i).Tag.Get("json"))
	}
	return keys
}

func assertJSONKeys(t *testing.T, object map[string]any, want []string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	sort.Strings(got)
	want = append([]string(nil), want...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON keys = %v, want %v", got, want)
	}
}
