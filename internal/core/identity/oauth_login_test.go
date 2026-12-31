// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package identity

import (
	"errors"
	"testing"
)

// A new account made with Google needs the terms like any other sign-up; an existing one just signs in.
func TestLoginOAuth_Terms(t *testing.T) {
	t.Setenv("ALLOW_REGISTRATION", "true")
	t.Setenv("REQUIRE_TERMS_ACCEPTANCE", "true")
	h := newVerifyHarness(t, false)
	if _, err := h.svc.LoginOAuth("admin@example.com", "Admin", "google", "g-admin", false); err != nil {
		t.Fatalf("the first account is exempt: %v", err)
	}
	if _, err := h.svc.LoginOAuth("ana@example.com", "Ana", "google", "g-ana", false); !errors.Is(err, ErrTermsNotAccepted) {
		t.Fatalf("without terms: %v", err)
	}
	if u, _ := h.auth.FindUserByEmail("ana@example.com"); u != nil {
		t.Fatal("the account was created without the terms")
	}
	ana, err := h.svc.LoginOAuth("ana@example.com", "Ana", "google", "g-ana", true)
	if err != nil {
		t.Fatal(err)
	}
	first := h.auth.termsAccepted[ana.ID]
	if !first.Equal(h.clock) {
		t.Fatalf("acceptance date = %v", first)
	}
	if _, err := h.svc.LoginOAuth("ana@example.com", "Ana", "google", "g-ana", false); err != nil {
		t.Fatalf("existing account: %v", err)
	}
	if !h.auth.termsAccepted[ana.ID].Equal(first) {
		t.Fatal("signing in changed the acceptance date")
	}
}

func TestLoginOAuth_Deactivated(t *testing.T) {
	h := newVerifyHarness(t, false)
	h.svc.Register("admin@example.com", "Admin", "Admin-pass-1")
	u := h.auth.users["admin@example.com"]
	u.Role, u.IsActive = RoleMember, false
	if _, err := h.svc.LoginOAuth("admin@example.com", "Admin", "google", "g-admin", true); !errors.Is(err, ErrUserDeactivated) {
		t.Fatalf("deactivated account: %v", err)
	}
	// The same Google account, after its address changed at Google.
	t.Setenv("ALLOW_REGISTRATION", "true")
	h.auth.users["new@example.com"] = u
	delete(h.auth.users, "admin@example.com")
	if _, err := h.svc.oauthUser("new@example.com", "Admin", "google", "g-admin"); !errors.Is(err, ErrUserDeactivated) {
		t.Fatalf("deactivated account found by provider: %v", err)
	}
}
