// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package identity

import (
	"errors"
	"net/mail"
	"strings"
)

// ErrInvalidEmail: the address is not a plain user@domain.tld address.
var ErrInvalidEmail = errors.New("invalid email address")

// maxEmailLength is the longest address SMTP accepts (RFC 5321).
const maxEmailLength = 254

// ValidateEmail accepts a bare address (no display name) whose domain has at least two labels, such as
// user@example.com: "user@gmailcom" or "user@localhost" cannot receive mail from the server.
func ValidateEmail(email string) error {
	if email == "" || len(email) > maxEmailLength || strings.TrimSpace(email) != email {
		return ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return ErrInvalidEmail
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return ErrInvalidEmail
	}
	labels := strings.Split(email[at+1:], ".")
	if len(labels) < 2 {
		return ErrInvalidEmail
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return ErrInvalidEmail
		}
		for _, c := range l {
			if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c > 127) {
				return ErrInvalidEmail
			}
		}
	}
	if tld := labels[len(labels)-1]; len(tld) < 2 {
		return ErrInvalidEmail
	}
	return nil
}
