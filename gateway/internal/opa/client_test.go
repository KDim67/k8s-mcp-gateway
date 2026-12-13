package opa

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEvaluateAllowAndDeny(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("strict-builtin-errors") != "true" {
			t.Errorf("expected strict-builtin-errors=true, got %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision_id":"dec-123","result":{"allow":true,"reason":"allowed"}}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL+"/v1/data/gateway/authz/decision", time.Second)
	dec, err := client.Evaluate(context.Background(), Input{AgentRole: "support-agent"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !dec.Allow || dec.DecisionID != "dec-123" {
		t.Fatalf("unexpected decision: %+v", dec)
	}
}

func TestEvaluateFailsClosedOnEmptyResultAndErrors(t *testing.T) {
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer emptySrv.Close()

	client := NewClient(emptySrv.URL, time.Second)
	dec, err := client.Evaluate(context.Background(), Input{AgentRole: "support-agent"})
	if err != nil {
		t.Fatalf("unexpected error for empty result: %v", err)
	}
	if dec.Allow {
		t.Fatal("expected fail-closed deny on empty OPA result")
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	errClient := NewClient(errSrv.URL, time.Second)
	if _, err := errClient.Evaluate(context.Background(), Input{}); err == nil {
		t.Fatal("expected error when OPA returns 500")
	}
}
