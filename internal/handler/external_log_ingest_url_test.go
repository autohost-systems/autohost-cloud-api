// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/arturo/autohost-cloud-api/internal/core/node"
)

type localNodeRepo struct {
	node.NodeRepository
	local *node.Node
}

func (r localNodeRepo) FindLocalNode() (*node.Node, error) { return r.local, nil }

func TestResolveIngestURL(t *testing.T) {
	vpn := "100.64.0.1"
	h := NewExternalLogHandler(nil, node.NewNodeService(localNodeRepo{local: &node.Node{IPVPN: &vpn, IPLocal: "192.168.1.10"}}))
	req := httptest.NewRequest("GET", "http://api.internal/v1/external-log-tokens", nil)
	for _, k := range []string{"API_PUBLIC_URL", "API_PORT", "PORT", "NEXT_PUBLIC_API_URL"} {
		t.Setenv(k, "")
	}

	if got, want := h.resolveIngestURL(req), "http://100.64.0.1:8080/v1/external-logs/ingest"; got != want {
		t.Errorf("without a public URL: got %q, want %q", got, want)
	}
	t.Setenv("API_PUBLIC_URL", "https://api.example.com/")
	if got, want := h.resolveIngestURL(req), "https://api.example.com/v1/external-logs/ingest"; got != want {
		t.Errorf("with a public URL: got %q, want %q", got, want)
	}
	t.Setenv("API_PUBLIC_URL", "")
	if got, want := NewExternalLogHandler(nil, nil).resolveIngestURL(req), "http://api.internal/v1/external-logs/ingest"; got != want {
		t.Errorf("without a local node: got %q, want %q", got, want)
	}
}
