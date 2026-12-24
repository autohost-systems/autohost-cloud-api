// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package identity

import (
	"errors"
	"testing"
)

func TestValidateEmail(t *testing.T) {
	for _, ok := range []string{"a@example.com", "first.last+tag@mail.example.co.uk", "x@sub-domain.io", "ñ@exämple.com"} {
		if err := ValidateEmail(ok); err != nil {
			t.Errorf("ValidateEmail(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"", "a@gmailcom", "a@localhost", "a@example.", "a@.com", "a@example..com", "@example.com",
		"a@-example.com", "a@example.c", " a@example.com", "Bob <a@example.com>", "a b@example.com",
		"a@exa_mple.com", "a@[127.0.0.1]", "noat.example.com",
	} {
		if err := ValidateEmail(bad); err == nil {
			t.Errorf("ValidateEmail(%q) = nil, want error", bad)
		}
	}
}

func TestRegisterRejectsAnInvalidEmail(t *testing.T) {
	h := newVerifyHarness(t, false)
	if _, err := h.svc.Register("ana@gmailcom", "Ana", "Ana-pass-1"); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("Register err = %v, want ErrInvalidEmail", err)
	}
	if n, _ := h.auth.CountUsers(); n != 0 {
		t.Fatalf("created %d users", n)
	}
}
