// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Arturo (AutoHost)

package handler

import (
	"testing"
)

func TestNormalizeVPNAddress(t *testing.T) {
	for in, want := range map[string]string{"": "", "100.64.0.5": "100.64.0.5", " 100.64.0.5/32 ": "100.64.0.5/32", "fd7a:115c:a1e0::1": "fd7a:115c:a1e0::1"} {
		got, err := normalizeVPNAddress(in)
		if err != nil || got != want {
			t.Errorf("normalizeVPNAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"1.2.3.4; reboot", "$(id)", "example.com", "1.2.3.4:80"} {
		if _, err := normalizeVPNAddress(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

func TestValidateBackupVolume(t *testing.T) {
	for _, ok := range []string{"pgdata", "my_app-data.v1", "/srv/app/data"} {
		if err := validateBackupVolume(ok); err != nil {
			t.Errorf("expected %q to be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"/", "vol:/x", "vol,ro", "/srv/../etc", "/srv/app/", "../x", "", "a\nb"} {
		if err := validateBackupVolume(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

func TestValidatePgIdentifierAPI(t *testing.T) {
	if err := validatePgIdentifier("user", "postgres"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"x; rm -rf /", "$(id)", "a b", ""} {
		if err := validatePgIdentifier("user", bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}
