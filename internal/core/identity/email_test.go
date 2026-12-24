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

func TestRegisterTermsAcceptance(t *testing.T) {
	h := newVerifyHarness(t, false)
	t.Setenv("REQUIRE_TERMS_ACCEPTANCE", "true")

	// The operator's first account is exempt.
	if _, _, err := h.svc.RegisterAndIssue("admin@example.com", "Admin", "Admin-pass-1", false, "", ""); err != nil {
		t.Fatalf("first account: %v", err)
	}
	if st, _ := h.svc.GetSetupStatus(); !st.TermsRequired {
		t.Fatal("setup status does not ask for the terms")
	}
	if _, _, err := h.svc.RegisterAndIssue("ana@example.com", "Ana", "Ana-pass-1", false, "", ""); !errors.Is(err, ErrTermsNotAccepted) {
		t.Fatalf("without terms: %v", err)
	}
	if n, _ := h.auth.CountUsers(); n != 1 {
		t.Fatalf("created %d users, want 1", n)
	}
	if _, _, err := h.svc.RegisterAndIssue("ana@example.com", "Ana", "Ana-pass-1", true, "", ""); err != nil {
		t.Fatalf("with terms: %v", err)
	}
	ana, _ := h.auth.FindUserByEmail("ana@example.com")
	if at, ok := h.auth.termsAccepted[ana.ID]; !ok || !at.Equal(h.clock) {
		t.Fatalf("acceptance not stored: %v %v", at, ok)
	}

	// Off by default: no acceptance needed, none stored.
	t.Setenv("REQUIRE_TERMS_ACCEPTANCE", "")
	if _, _, err := h.svc.RegisterAndIssue("bob@example.com", "Bob", "Bob-pass-1", false, "", ""); err != nil {
		t.Fatalf("terms off: %v", err)
	}
	bob, _ := h.auth.FindUserByEmail("bob@example.com")
	if _, ok := h.auth.termsAccepted[bob.ID]; ok {
		t.Fatal("stored an acceptance that was not given")
	}
}
