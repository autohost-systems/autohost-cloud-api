// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package identity

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/arturo/autohost-cloud-api/internal/platform/mailer"
)

type recordingSender struct{ sent []mailer.Message }

func (f *recordingSender) Send(_ context.Context, m mailer.Message) error {
	f.sent = append(f.sent, m)
	return nil
}

func syncService(s EmailSender) *NotificationService {
	svc := NewNotificationService(s)
	svc.send = func(f func()) { f() }
	return svc
}

func TestSystemAlertEmailEscapesAndDropsRawHTML(t *testing.T) {
	msg := systemAlertEmail(SystemAlert{
		Recipient:    "a@example.com",
		Severity:     "CRITICAL",
		Service:      "backup",
		Title:        "<b>job</b> failed",
		MarkdownLogs: "**bold** <script>alert(1)</script>",
		Metadata:     map[string]string{"node": "<n1>"},
	})
	if msg.To != "a@example.com" {
		t.Fatalf("to = %q", msg.To)
	}
	for _, bad := range []string{"<script>", "<b>job</b>", "<n1>"} {
		if strings.Contains(msg.HTML, bad) {
			t.Errorf("HTML contains %q", bad)
		}
	}
	for _, want := range []string{"<strong>bold</strong>", "&lt;b&gt;job&lt;/b&gt; failed", "&lt;n1&gt;"} {
		if !strings.Contains(msg.HTML, want) {
			t.Errorf("HTML misses %q", want)
		}
	}
	if !strings.Contains(msg.Subject, "job") || msg.Text == "" {
		t.Errorf("subject %q, text %q", msg.Subject, msg.Text)
	}
}

func TestNotificationServiceSends(t *testing.T) {
	f := &recordingSender{}
	svc := syncService(f)
	if err := svc.SendSystemAlert(context.Background(), SystemAlert{Recipient: "a@example.com", Title: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SendSystemAlert(context.Background(), SystemAlert{Title: "no recipient"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FRONTEND_URL", "https://panel.example.com/")
	svc.SendWelcome("bob@example.com", "")
	if len(f.sent) != 2 {
		t.Fatalf("sent %d emails, want 2", len(f.sent))
	}
	w := f.sent[1]
	if w.To != "bob@example.com" || !strings.Contains(w.HTML, "https://panel.example.com/login") || !strings.Contains(w.HTML, "Hi bob,") {
		t.Errorf("welcome = %+v", w)
	}
}

func TestNotificationServiceWithoutSMTP(t *testing.T) {
	svc := NewNotificationService(nil)
	if svc.Enabled() {
		t.Fatal("enabled without a sender")
	}
	svc.SendWelcome("bob@example.com", "Bob")
	if err := svc.SendSystemAlert(context.Background(), SystemAlert{Recipient: "a@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Send(context.Background(), mailer.Message{To: "a@example.com"}); !errors.Is(err, ErrEmailUnavailable) {
		t.Fatalf("Send err = %v", err)
	}
	var nilSvc *NotificationService
	nilSvc.SendWelcome("bob@example.com", "Bob")
}
