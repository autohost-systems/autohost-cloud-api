// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package handler

import (
	"strings"
	"testing"
)

func TestNodeStatusReportEmail(t *testing.T) {
	msg := nodeStatusReportEmail(nodeStatusReport{
		Date:        "2026-12-24",
		Recipient:   "a@example.com",
		NodesActive: 1,
		NodesAlerts: 1,
		Nodes: []nodeReportRow{
			{Node: "web<1>", Group: "Prod", Active: true, CPUAvg: 12.34, Alerts24h: 2, AlertTypes: []string{"cpu"}},
			{Node: "db", Group: "No group"},
		},
	})
	if msg.To != "a@example.com" || msg.Subject != "AutoHost daily report 2026-12-24: 1/2 nodes online, 1 with alerts" {
		t.Fatalf("to %q subject %q", msg.To, msg.Subject)
	}
	if strings.Contains(msg.HTML, "web<1>") || !strings.Contains(msg.HTML, "web&lt;1&gt;") {
		t.Error("node name is not escaped")
	}
	for _, want := range []string{"12.3%", "2 (cpu)", "offline", "online"} {
		if !strings.Contains(msg.Text, want) {
			t.Errorf("text misses %q:\n%s", want, msg.Text)
		}
	}
	// Groups sorted: "No group" comes before "Prod".
	if strings.Index(msg.Text, "No group") > strings.Index(msg.Text, "Prod") {
		t.Error("groups are not sorted")
	}
}
