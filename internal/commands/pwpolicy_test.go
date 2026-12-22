package commands

import (
	"math"
	"testing"

	samr "github.com/oiweiwei/go-msrpc/msrpc/samr/samr/v1"
)

func TestDecodePwProps(t *testing.T) {
	cases := map[uint32]string{
		0x0:  "-",
		0x1:  "COMPLEX",
		0x11: "COMPLEX,STORE_CLEARTEXT",
		0x20: "REFUSE_PASSWORD_CHANGE",
	}
	for in, want := range cases {
		if got := decodePwProps(in); got != want {
			t.Errorf("decodePwProps(0x%x) = %q, want %q", in, got, want)
		}
	}
}

func TestDurFrom100ns(t *testing.T) {
	const day = int64(86400) * 10_000_000 // one day in 100-ns units
	cases := []struct {
		in   int64
		want string
	}{
		{math.MinInt64, "never"},
		{0, "none"},
		{-60 * 10_000_000, "1m"},     // 60s
		{-90 * 10_000_000, "1m 30s"}, // 90s
		{-42 * day, "42d"},           // 42 days
	}
	for _, c := range cases {
		if got := durFrom100ns(c.in); got != c.want {
			t.Errorf("durFrom100ns(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFiletimeStr(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "never"},
		{-1, "never"},
		{math.MaxInt64, "never"},
		// 2000-01-01 00:00:00 UTC = unix 946684800; +11644473600s, *1e7 ticks.
		{(946684800 + 11644473600) * 10_000_000, "2000-01-01 00:00:00 UTC"},
	}
	for _, c := range cases {
		if got := filetimeStr(c.in); got != c.want {
			t.Errorf("filetimeStr(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestOldLarge(t *testing.T) {
	if got := oldLarge(&samr.OldLargeInteger{HighPart: -1, LowPart: 0xFFFFFFFF}); got != -1 {
		t.Errorf("oldLarge(-1,0xFFFFFFFF) = %d, want -1", got)
	}
	if got := oldLarge(nil); got != 0 {
		t.Errorf("oldLarge(nil) = %d, want 0", got)
	}
}
