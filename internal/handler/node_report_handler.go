// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/arturo/autohost-cloud-api/internal/core/apps"
	"github.com/arturo/autohost-cloud-api/internal/core/identity"
	"github.com/arturo/autohost-cloud-api/internal/core/node"
	"github.com/arturo/autohost-cloud-api/internal/handler/middleware"
	"github.com/arturo/autohost-cloud-api/internal/handler/response"
	"github.com/arturo/autohost-cloud-api/internal/platform/mailer"
	"github.com/go-chi/chi/v5"
)

const (
	activeThreshold = 5 * time.Minute
	reportWindow    = 24 * time.Hour
)

type NodeReportHandler struct {
	nodeService           *node.NodeService
	authService           *identity.AuthService
	metricService         *node.NodeMetricService
	alertEventService     *node.AlertEventService
	reportSettingsService *identity.ReportSettingsService
	projectService        *apps.ProjectService
	notifications         *identity.NotificationService
}

func NewNodeReportHandler(
	nodeService *node.NodeService,
	authService *identity.AuthService,
	metricService *node.NodeMetricService,
	alertEventService *node.AlertEventService,
	reportSettingsService *identity.ReportSettingsService,
	projectService *apps.ProjectService,
	notifications *identity.NotificationService,
) *NodeReportHandler {
	return &NodeReportHandler{
		nodeService:           nodeService,
		authService:           authService,
		metricService:         metricService,
		alertEventService:     alertEventService,
		reportSettingsService: reportSettingsService,
		projectService:        projectService,
		notifications:         notifications,
	}
}

func (h *NodeReportHandler) Routes() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.Auth)
	r.Post("/node-status/trigger", h.TriggerNodeStatusReport)
	r.Get("/settings", h.GetReportSettings)
	r.Put("/settings", h.UpdateReportSettings)
	return r
}

func (h *NodeReportHandler) GetReportSettings(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.RequireUserID(w, r)
	if !ok {
		return
	}
	settings, err := h.reportSettingsService.Get(userID)
	if err != nil {
		log.Printf("[ERROR] get report settings: %v", err)
		response.RespondError(w, http.StatusInternalServerError, "could not get report settings")
		return
	}
	excluded := settings.ExcludedNodeIDs
	if excluded == nil {
		excluded = []string{}
	}
	response.RespondJSON(w, http.StatusOK, map[string]any{
		"enabled":           settings.Enabled,
		"hour_utc":          settings.HourUTC,
		"excluded_node_ids": excluded,
	})
}

func (h *NodeReportHandler) UpdateReportSettings(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.RequireUserID(w, r)
	if !ok {
		return
	}
	var body struct {
		Enabled         bool     `json:"enabled"`
		HourUTC         int      `json:"hour_utc"`
		ExcludedNodeIDs []string `json:"excluded_node_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		response.RespondError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.HourUTC < 0 || body.HourUTC > 23 {
		response.RespondError(w, http.StatusBadRequest, "hour_utc must be between 0 and 23")
		return
	}
	if body.ExcludedNodeIDs == nil {
		body.ExcludedNodeIDs = []string{}
	}
	if err := h.reportSettingsService.Upsert(userID, body.Enabled, body.HourUTC, body.ExcludedNodeIDs); err != nil {
		log.Printf("[ERROR] update report settings: %v", err)
		response.RespondError(w, http.StatusInternalServerError, "could not update report settings")
		return
	}
	response.RespondJSON(w, http.StatusOK, map[string]any{
		"enabled":           body.Enabled,
		"hour_utc":          body.HourUTC,
		"excluded_node_ids": body.ExcludedNodeIDs,
	})
}

// nodeReportRow is one node in the daily status report.
type nodeReportRow struct {
	Node       string
	Group      string
	Active     bool
	CPUAvg     float64
	CPUPeak    float64
	RAMAvg     float64
	DiskFree   float64
	Alerts24h  int
	AlertTypes []string
}

// nodeStatusReport is the daily status report of one user's nodes.
type nodeStatusReport struct {
	Date        string
	Recipient   string
	NodesActive int
	NodesAlerts int
	Nodes       []nodeReportRow
}

func (h *NodeReportHandler) TriggerNodeStatusReport(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.RequireUserID(w, r)
	if !ok {
		return
	}

	result, err := h.BuildAndSendForUser(r.Context(), userID)
	if errors.Is(err, identity.ErrEmailUnavailable) {
		response.RespondError(w, http.StatusServiceUnavailable, "email is not configured on this server")
		return
	}
	if err != nil {
		log.Printf("[ERROR] node report trigger: %v", err)
		response.RespondError(w, http.StatusInternalServerError, "could not send the report")
		return
	}

	response.RespondJSON(w, http.StatusOK, result)
}

// BuildAndSendForUser builds the node status report of the given user and emails it to them. Returns a
// summary for the API response; identity.ErrEmailUnavailable when the server has no SMTP.
func (h *NodeReportHandler) BuildAndSendForUser(ctx context.Context, userID string) (map[string]any, error) {
	if !h.notifications.Enabled() {
		return nil, identity.ErrEmailUnavailable
	}
	now := time.Now()
	since := now.Add(-reportWindow)

	user, err := h.authService.GetByID(userID)
	if err != nil || user == nil {
		return nil, fmt.Errorf("could not resolve user")
	}

	// Fetch report settings to get excluded nodes
	settings, err := h.reportSettingsService.Get(userID)
	excludedSet := make(map[string]bool)
	if err == nil && settings != nil {
		for _, id := range settings.ExcludedNodeIDs {
			excludedSet[id] = true
		}
	}

	// Fetch user's projects/groups
	projects, err := h.projectService.GetByUser(userID)
	if err != nil {
		log.Printf("[WARN] node report: fetch projects: %v", err)
	}
	projectNameByID := make(map[string]string)
	for _, p := range projects {
		projectNameByID[p.ID] = p.Name
	}

	nodes, err := h.nodeService.GetByOwnerWithMetrics(userID)
	if err != nil {
		return nil, fmt.Errorf("could not fetch nodes")
	}

	periodStats, err := h.metricService.GetNodePeriodStats(userID, since)
	if err != nil {
		return nil, fmt.Errorf("could not fetch metric stats")
	}

	alertSummaries, err := h.alertEventService.ListNodeAlertSummaryByUserID(userID, since)
	if err != nil {
		log.Printf("[WARN] node report: alert summaries: %v", err)
	}

	statsByID := make(map[string]*node.NodePeriodStats, len(periodStats))
	for _, s := range periodStats {
		statsByID[s.NodeID] = s
	}

	alertSummaryByID := make(map[string]*node.NodeAlertSummary, len(alertSummaries))
	for _, a := range alertSummaries {
		alertSummaryByID[a.NodeID] = a
	}

	var activeCount int
	var nodesWithAlerts int
	var rows []nodeReportRow

	for _, n := range nodes {
		// Skip nodes excluded from report
		if excludedSet[n.ID] {
			continue
		}

		isActive := n.LastSeenAt != nil && now.Sub(*n.LastSeenAt) < activeThreshold
		if isActive {
			activeCount++
		}

		stats := statsByID[n.ID]
		var cpuAvg, cpuMax, ramAvg, diskFree float64
		if stats != nil {
			cpuAvg = stats.CPUAvg
			cpuMax = stats.CPUMax
			ramAvg = stats.RAMAvg
			diskFree = stats.DiskFreeAvg
		}

		alertCount24h := 0
		var alertTypes []string
		if summary := alertSummaryByID[n.ID]; summary != nil {
			alertCount24h = summary.Count
			for _, t := range summary.Types {
				alertTypes = append(alertTypes, string(t))
			}
		}
		if alertCount24h > 0 {
			nodesWithAlerts++
		}

		group := "No group"
		if n.ProjectID != nil {
			if name, exists := projectNameByID[*n.ProjectID]; exists && name != "" {
				group = name
			}
		}

		rows = append(rows, nodeReportRow{
			Node:       n.Hostname,
			Group:      group,
			Active:     isActive,
			CPUAvg:     cpuAvg,
			CPUPeak:    cpuMax,
			RAMAvg:     ramAvg,
			DiskFree:   diskFree,
			Alerts24h:  alertCount24h,
			AlertTypes: alertTypes,
		})
	}

	report := nodeStatusReport{
		Date:        now.UTC().Format("2006-01-02"),
		Recipient:   user.Email,
		NodesActive: activeCount,
		NodesAlerts: nodesWithAlerts,
		Nodes:       rows,
	}
	if err := h.notifications.Send(ctx, nodeStatusReportEmail(report)); err != nil {
		return nil, fmt.Errorf("send report: %w", err)
	}
	log.Printf("[INFO] node status report sent for user %s: active=%d alerts=%d nodes=%d",
		userID, activeCount, nodesWithAlerts, len(rows))

	return map[string]any{
		"status":       "sent",
		"nodes_total":  len(rows),
		"nodes_active": activeCount,
		"nodes_alerts": nodesWithAlerts,
		"report_date":  report.Date,
	}, nil
}

// nodeStatusReportEmail renders the report as an email, grouped by project.
func nodeStatusReportEmail(rep nodeStatusReport) mailer.Message {
	nodes := append([]nodeReportRow(nil), rep.Nodes...)
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Group != nodes[j].Group {
			return nodes[i].Group < nodes[j].Group
		}
		return nodes[i].Node < nodes[j].Node
	})
	subject := fmt.Sprintf("AutoHost daily report %s: %d/%d nodes online", rep.Date, rep.NodesActive, len(nodes))
	if rep.NodesAlerts > 0 {
		subject += fmt.Sprintf(", %d with alerts", rep.NodesAlerts)
	}

	var text strings.Builder
	fmt.Fprintf(&text, "AutoHost daily report, %s (last 24 hours)\n\n", rep.Date)
	fmt.Fprintf(&text, "Nodes online: %d of %d. Nodes with alerts: %d.\n\n", rep.NodesActive, len(nodes), rep.NodesAlerts)

	cell := `style="padding:6px 8px;border-bottom:1px solid #e4e4e7"`
	var b strings.Builder
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">Daily report</h2>`)
	b.WriteString(`<p style="margin:0 0 16px;color:#71717a;font-size:13px">` + html.EscapeString(rep.Date) + ` · last 24 hours</p>`)
	fmt.Fprintf(&b, `<p style="margin:0 0 16px">Nodes online: <strong>%d of %d</strong> · with alerts: <strong>%d</strong></p>`,
		rep.NodesActive, len(nodes), rep.NodesAlerts)
	if len(nodes) == 0 {
		b.WriteString(`<p style="color:#71717a">No nodes in this report.</p>`)
		text.WriteString("No nodes in this report.\n")
	} else {
		b.WriteString(`<table style="border-collapse:collapse;font-size:13px;width:100%"><tr style="text-align:left;color:#71717a">`)
		for _, h := range []string{"Node", "Status", "CPU avg / peak", "RAM avg", "Disk free", "Alerts"} {
			b.WriteString(`<th ` + cell + `>` + h + `</th>`)
		}
		b.WriteString(`</tr>`)
		group := ""
		for i, n := range nodes {
			if i == 0 || n.Group != group {
				group = n.Group
				b.WriteString(`<tr><td colspan="6" style="padding:10px 8px 4px;font-weight:600">` + html.EscapeString(group) + `</td></tr>`)
				fmt.Fprintf(&text, "%s\n", group)
			}
			status, color := "offline", "#dc2626"
			if n.Active {
				status, color = "online", "#16a34a"
			}
			alerts := fmt.Sprintf("%d", n.Alerts24h)
			if len(n.AlertTypes) > 0 {
				alerts += " (" + strings.Join(n.AlertTypes, ", ") + ")"
			}
			fmt.Fprintf(&b, `<tr><td %s>%s</td><td %s><span style="color:%s">%s</span></td><td %s>%.1f%% / %.1f%%</td><td %s>%.1f%%</td><td %s>%.1f%%</td><td %s>%s</td></tr>`,
				cell, html.EscapeString(n.Node), cell, color, status, cell, n.CPUAvg, n.CPUPeak, cell, n.RAMAvg, cell, n.DiskFree, cell, html.EscapeString(alerts))
			fmt.Fprintf(&text, "  %s: %s, CPU %.1f%% avg / %.1f%% peak, RAM %.1f%%, disk free %.1f%%, alerts %s\n",
				n.Node, status, n.CPUAvg, n.CPUPeak, n.RAMAvg, n.DiskFree, alerts)
		}
		b.WriteString(`</table>`)
	}
	return mailer.Message{To: rep.Recipient, Subject: subject, Text: text.String(), HTML: identity.EmailLayout(b.String())}
}
