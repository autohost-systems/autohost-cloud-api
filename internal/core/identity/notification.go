// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package identity

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"github.com/arturo/autohost-cloud-api/internal/platform/mailer"
)

// ErrEmailUnavailable: the server has no SMTP configured.
var ErrEmailUnavailable = errors.New("email is not configured on this server (SMTP_HOST)")

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityWarning  Severity = "WARNING"
	SeverityCritical Severity = "CRITICAL"
	SeveritySuccess  Severity = "SUCCESS"
)

// SystemAlert is an alert email: a title, a Markdown body (MarkdownLogs) and key/value details.
type SystemAlert struct {
	Recipient    string            `json:"recipient"`
	Severity     string            `json:"severity"`
	Service      string            `json:"service"`
	Title        string            `json:"title"`
	Timestamp    string            `json:"timestamp"`
	MarkdownLogs string            `json:"markdownLogs"`
	Metadata     map[string]string `json:"metadata"`
}

// NotificationAlertItem represents an alert event enriched with node details for the notification bell.
type NotificationAlertItem struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	NodeName  string    `json:"node_name,omitempty"`
	AlertType string    `json:"alert_type"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

// NotificationLogItem represents an external log entry enriched with node details for the notification bell.
type NotificationLogItem struct {
	ID        string    `json:"id"`
	NodeID    *string   `json:"node_id,omitempty"`
	NodeName  string    `json:"node_name,omitempty"`
	Title     string    `json:"title"`
	Level     string    `json:"level"`
	Message   *string   `json:"message,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// NotificationSummary aggregates unread counts and recent events for global notifications and badges.
type NotificationSummary struct {
	UnreadAlertsCount int                      `json:"unread_alerts_count"`
	UnreadLogsCount   int                      `json:"unread_logs_count"`
	TotalUnread       int                      `json:"total_unread"`
	LastSeenAlertsAt  time.Time                `json:"last_seen_alerts_at"`
	LastSeenLogsAt    time.Time                `json:"last_seen_logs_at"`
	RecentAlerts      []*NotificationAlertItem `json:"recent_alerts"`
	RecentLogs        []*NotificationLogItem   `json:"recent_logs"`
}

// NotificationMarkerRepository defines methods to track user read markers and notification summaries.
type NotificationMarkerRepository interface {
	// GetSummary counts and lists the alerts addressed to userID or fired on alertNodeIDs (nodes shared
	// with them), and their external logs.
	GetSummary(ctx context.Context, userID string, alertNodeIDs []string) (*NotificationSummary, error)
	Acknowledge(ctx context.Context, userID, scope string) error
}

// NotificationService emails alerts, auto-heal events and the welcome message through the server's SMTP
// sender. Without SMTP (sender nil) every send is a no-op.
type NotificationService struct {
	sender EmailSender
	// send runs a delivery; asynchronous outside tests, so callers never wait on the SMTP server.
	send func(func())
}

func NewNotificationService(sender EmailSender) *NotificationService {
	return &NotificationService{sender: sender, send: func(f func()) { go f() }}
}

// Enabled reports whether the server can send email.
func (s *NotificationService) Enabled() bool {
	return s != nil && s.sender != nil
}

// SendSystemAlert emails an alert to its recipient in the background. Delivery errors are logged.
func (s *NotificationService) SendSystemAlert(_ context.Context, alert SystemAlert) error {
	if !s.Enabled() || strings.TrimSpace(alert.Recipient) == "" {
		return nil
	}
	if alert.Timestamp == "" {
		alert.Timestamp = time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	}
	msg := systemAlertEmail(alert)
	s.send(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := s.sender.Send(ctx, msg); err != nil {
			log.Printf("[ERROR] notification: email %q (%s): %v", alert.Title, alert.Service, err)
		}
	})
	return nil
}

// SendWelcome emails a new account the link to sign in, in the background.
func (s *NotificationService) SendWelcome(recipient, userName string) {
	if !s.Enabled() || strings.TrimSpace(recipient) == "" {
		return
	}
	frontendURL := strings.TrimRight(strings.TrimSpace(os.Getenv("FRONTEND_URL")), "/")
	if frontendURL == "" {
		return // no address to put in the email
	}
	if strings.TrimSpace(userName) == "" {
		userName, _, _ = strings.Cut(recipient, "@")
	}
	msg := welcomeEmail(recipient, userName, frontendURL+"/login")
	s.send(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := s.sender.Send(ctx, msg); err != nil {
			log.Printf("[ERROR] notification: welcome email: %v", err)
		}
	})
}

// Send delivers a message now (the daily report waits to know whether it went out).
func (s *NotificationService) Send(ctx context.Context, msg mailer.Message) error {
	if !s.Enabled() {
		return ErrEmailUnavailable
	}
	return s.sender.Send(ctx, msg)
}
