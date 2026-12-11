package api

import (
	"strings"
	"testing"

	"github.com/arumes31/resolix/webgui/internal/models"
)

func TestClampIngestEventBoundsAgentStrings(t *testing.T) {
	long := strings.Repeat("x", 4096)
	event := models.QueryEvent{Type: long, ClientIP: long, ID: long, Upstream: long, MatchedRule: long}
	clampIngestEvent(&event)
	if len(event.Type) != 16 || len(event.ClientIP) != 64 || len(event.ID) != 64 ||
		len(event.Upstream) != maxIngestTextLength || len(event.MatchedRule) != maxIngestTextLength {
		t.Fatalf("event not clamped: %d %d %d %d %d",
			len(event.Type), len(event.ClientIP), len(event.ID), len(event.Upstream), len(event.MatchedRule))
	}
}

func TestClampHeartbeatBoundsStringsAndMaps(t *testing.T) {
	long := strings.Repeat("x", 4096)
	health := make(map[string]float64, maxNodeHealthEntries+1)
	endpoints := map[string]string{long: long}
	for i := 0; i <= maxNodeHealthEntries; i++ {
		health[strings.Repeat("h", i+1)] = 1
	}
	hb := models.HeartbeatPayload{Version: long, ConfigApplyError: long, Health: health, ForwarderEndpointErrors: endpoints}
	clampHeartbeat(&hb)
	if len(hb.Version) != maxNodeTextLength || len(hb.ConfigApplyError) != maxNodeErrorLength || hb.Health != nil {
		t.Fatalf("heartbeat not clamped: %d %d %d", len(hb.Version), len(hb.ConfigApplyError), len(hb.Health))
	}
	for endpoint, message := range hb.ForwarderEndpointErrors {
		if len(endpoint) != maxNodeTextLength || len(message) != maxNodeErrorLength {
			t.Fatalf("endpoint error not clamped: %d %d", len(endpoint), len(message))
		}
	}
}
