package commands

import "testing"

func TestPrimaryGroupLabelWellKnown(t *testing.T) {
	// Well-known RIDs resolve offline (nil session/handle are never touched).
	if got := primaryGroupLabel(nil, nil, 513); got != "Domain Users (513)" {
		t.Fatalf("primaryGroupLabel(513) = %q", got)
	}
	if got := primaryGroupLabel(nil, nil, 512); got != "Domain Admins (512)" {
		t.Fatalf("primaryGroupLabel(512) = %q", got)
	}
}
