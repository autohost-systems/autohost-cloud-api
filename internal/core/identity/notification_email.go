// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package identity

import (
	"bytes"
	"html"
	"sort"
	"strings"

	"github.com/yuin/goldmark"

	"github.com/arturo/autohost-cloud-api/internal/platform/mailer"
)

// emailMarkdown renders alert bodies. Raw HTML in them is dropped (goldmark's default), so a service name
// or an error message cannot add markup to the email.
var emailMarkdown = goldmark.New()

var severityColors = map[string]string{
	string(SeverityCritical): "#dc2626",
	string(SeverityWarning):  "#d97706",
	string(SeveritySuccess):  "#16a34a",
	string(SeverityInfo):     "#2563eb",
}

// EmailLayout wraps an email body in AutoHost's layout.
func EmailLayout(body string) string {
	return `<!doctype html><html><body style="margin:0;padding:24px;background:#f4f4f5;font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#111;line-height:1.5">` +
		`<div style="max-width:640px;margin:0 auto;background:#fff;border:1px solid #e4e4e7;border-radius:8px;padding:24px">` +
		body +
		`<p style="margin-top:24px;color:#71717a;font-size:12px">Sent by AutoHost.</p>` +
		`</div></body></html>`
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// systemAlertEmail renders an alert: severity, title, details table and the Markdown body.
func systemAlertEmail(a SystemAlert) mailer.Message {
	severity := strings.ToUpper(strings.TrimSpace(a.Severity))
	if severity == "" {
		severity = string(SeverityInfo)
	}
	color := severityColors[severity]
	if color == "" {
		color = severityColors[string(SeverityInfo)]
	}

	var text strings.Builder
	text.WriteString(a.Title + "\n\n")
	text.WriteString("Severity: " + severity + "\n")
	if a.Service != "" {
		text.WriteString("Service: " + a.Service + "\n")
	}
	text.WriteString("Time: " + a.Timestamp + "\n")
	for _, k := range sortedKeys(a.Metadata) {
		if v := a.Metadata[k]; v != "" {
			text.WriteString(k + ": " + v + "\n")
		}
	}
	if strings.TrimSpace(a.MarkdownLogs) != "" {
		text.WriteString("\n" + a.MarkdownLogs + "\n")
	}

	var b strings.Builder
	b.WriteString(`<p style="margin:0 0 8px"><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:600;color:#fff;background:` + color + `">` + html.EscapeString(severity) + `</span>`)
	if a.Service != "" {
		b.WriteString(` <span style="color:#71717a;font-size:13px">` + html.EscapeString(a.Service) + `</span>`)
	}
	b.WriteString(`</p>`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">` + html.EscapeString(a.Title) + `</h2>`)
	b.WriteString(`<p style="margin:0 0 16px;color:#71717a;font-size:13px">` + html.EscapeString(a.Timestamp) + `</p>`)
	if len(a.Metadata) > 0 {
		b.WriteString(`<table style="border-collapse:collapse;font-size:13px;margin-bottom:16px">`)
		for _, k := range sortedKeys(a.Metadata) {
			v := a.Metadata[k]
			if v == "" {
				continue
			}
			b.WriteString(`<tr><td style="padding:2px 12px 2px 0;color:#71717a">` + html.EscapeString(k) +
				`</td><td style="padding:2px 0;font-family:ui-monospace,monospace">` + html.EscapeString(v) + `</td></tr>`)
		}
		b.WriteString(`</table>`)
	}
	if strings.TrimSpace(a.MarkdownLogs) != "" {
		var md bytes.Buffer
		if err := emailMarkdown.Convert([]byte(a.MarkdownLogs), &md); err == nil {
			b.WriteString(`<div style="font-size:14px">` + md.String() + `</div>`)
		} else {
			b.WriteString(`<pre style="white-space:pre-wrap;font-size:13px">` + html.EscapeString(a.MarkdownLogs) + `</pre>`)
		}
	}

	return mailer.Message{To: a.Recipient, Subject: a.Title, Text: text.String(), HTML: EmailLayout(b.String())}
}

// welcomeEmail greets a new account with the sign-in link.
func welcomeEmail(to, name, loginURL string) mailer.Message {
	text := "Hi " + name + ",\n\nYour AutoHost account is ready. Sign in here:\n\n" + loginURL +
		"\n\nFrom the panel you can connect your servers, deploy apps and set up alerts and backups.\n"
	body := `<p>Hi ` + html.EscapeString(name) + `,</p>` +
		`<p>Your AutoHost account is ready.</p>` +
		`<p><a href="` + html.EscapeString(loginURL) + `" style="display:inline-block;padding:10px 18px;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none">Sign in</a></p>` +
		`<p style="color:#555;font-size:13px">From the panel you can connect your servers, deploy apps and set up alerts and backups.</p>`
	return mailer.Message{To: to, Subject: "Welcome to AutoHost", Text: text, HTML: EmailLayout(body)}
}
