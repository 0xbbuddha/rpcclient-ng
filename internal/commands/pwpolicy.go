package commands

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/0xbbuddha/rpcclient-ng/internal/output"
	"github.com/0xbbuddha/rpcclient-ng/internal/session"

	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	samr "github.com/oiweiwei/go-msrpc/msrpc/samr/samr/v1"
)

// filetimeStr renders a Windows FILETIME (100-ns ticks since 1601-01-01) as a
// UTC date. 0 (and any non-positive value) and the max value both mean "never".
func filetimeStr(ticks int64) string {
	if ticks <= 0 || ticks == math.MaxInt64 {
		return "never"
	}
	const (
		ticksPerSec = 10_000_000
		epochDiff   = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	)
	return time.Unix(ticks/ticksPerSec-epochDiff, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

// filetimeDate is filetimeStr trimmed to the date, for compact table columns.
func filetimeDate(ticks int64) string {
	if ticks <= 0 || ticks == math.MaxInt64 {
		return "never"
	}
	const (
		ticksPerSec = 10_000_000
		epochDiff   = 11644473600
	)
	return time.Unix(ticks/ticksPerSec-epochDiff, 0).UTC().Format("2006-01-02")
}

// passwordPropertyFlags decodes the DOMAIN_PASSWORD_* bitfield (MS-SAMR 2.2.3.2).
var passwordPropertyFlags = []struct {
	bit  uint32
	name string
}{
	{0x1, "COMPLEX"},
	{0x2, "NO_ANON_CHANGE"},
	{0x4, "NO_CLEAR_CHANGE"},
	{0x8, "LOCKOUT_ADMINS"},
	{0x10, "STORE_CLEARTEXT"},
	{0x20, "REFUSE_PASSWORD_CHANGE"},
}

func decodePwProps(p uint32) string {
	var tags []string
	for _, f := range passwordPropertyFlags {
		if p&f.bit != 0 {
			tags = append(tags, f.name)
		}
	}
	if len(tags) == 0 {
		return "-"
	}
	return strings.Join(tags, ",")
}

// durFrom100ns renders a SAMR duration (stored as negative 100-nanosecond
// intervals) as a human string: MinInt64 means "never", 0 means "none".
func durFrom100ns(quad int64) string {
	if quad == math.MinInt64 {
		return "never"
	}
	if quad == 0 {
		return "none"
	}
	sec := quad / 10_000_000
	if sec < 0 {
		sec = -sec
	}
	return humanDuration(sec)
}

func humanDuration(sec int64) string {
	d, h, m, s := sec/86400, (sec%86400)/3600, (sec%3600)/60, sec%60
	var parts []string
	if d > 0 {
		parts = append(parts, fmt.Sprintf("%dd", d))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%dh", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%dm", m))
	}
	if s > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%ds", s))
	}
	return strings.Join(parts, " ")
}

func oldLarge(o *samr.OldLargeInteger) int64 {
	if o == nil {
		return 0
	}
	return int64(o.HighPart)<<32 | int64(o.LowPart)
}

func quadDur(l *dtyp.LargeInteger) string {
	if l == nil {
		return "none"
	}
	return durFrom100ns(l.QuadPart)
}

var getDomPwInfoCmd = &Command{
	Name:    "getdompwinfo",
	Aliases: []string{"getpwpolicy"},
	Usage:   "getdompwinfo",
	Help:    "Show the full domain password & lockout policy (length, history, ages, complexity, lockout).",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		if err := s.EnsureSAMR(); err != nil {
			return err
		}
		h, _, err := s.OpenCurrentDomain()
		if err != nil {
			return pwInfoFallback(s, out, err)
		}

		var pairs [][2]string
		if p1, e1 := s.Samr().QueryInformationDomain(s.Context(), &samr.QueryInformationDomainRequest{
			Domain:                 h,
			DomainInformationClass: samr.DomainInformationClassPasswordInformation,
		}); e1 == nil && p1.Buffer != nil {
			if pb, ok := p1.Buffer.GetValue().(*samr.DomainPasswordInformation); ok {
				pairs = append(pairs,
					[2]string{"Minimum password length", strconv.FormatUint(uint64(pb.MinPasswordLength), 10)},
					[2]string{"Password history length", strconv.FormatUint(uint64(pb.PasswordHistoryLength), 10)},
					[2]string{"Maximum password age", durFrom100ns(oldLarge(pb.MaxPasswordAge))},
					[2]string{"Minimum password age", durFrom100ns(oldLarge(pb.MinPasswordAge))},
					[2]string{"Password properties", fmt.Sprintf("0x%08x", pb.PasswordProperties)},
					[2]string{"  flags", decodePwProps(pb.PasswordProperties)},
					[2]string{"Complexity enabled", yesNo(pb.PasswordProperties&0x1 != 0)},
					[2]string{"Cleartext storage", yesNo(pb.PasswordProperties&0x10 != 0)},
				)
			}
		}
		if p12, e12 := s.Samr().QueryInformationDomain(s.Context(), &samr.QueryInformationDomainRequest{
			Domain:                 h,
			DomainInformationClass: samr.DomainInformationClassLockoutInformation,
		}); e12 == nil && p12.Buffer != nil {
			if lb, ok := p12.Buffer.GetValue().(*samr.DomainLockoutInformation); ok {
				threshold := "disabled (0)"
				if lb.LockoutThreshold > 0 {
					threshold = fmt.Sprintf("%d attempts", lb.LockoutThreshold)
				}
				pairs = append(pairs,
					[2]string{"Lockout threshold", threshold},
					[2]string{"Lockout duration", quadDur(lb.LockoutDuration)},
					[2]string{"Lockout observation window", quadDur(lb.LockoutObservationWindow)},
				)
			}
		}

		if len(pairs) == 0 {
			return pwInfoFallback(s, out, fmt.Errorf("domain query returned no policy"))
		}
		out.KeyValues(pairs)
		return nil
	},
}

// pwInfoFallback shows the basic policy via GetDomainPasswordInformation when
// the richer SamrQueryInformationDomain path is unavailable (e.g. a restricted
// null session that cannot open the domain handle).
func pwInfoFallback(s *session.Session, out *output.Printer, cause error) error {
	resp, err := s.Samr().GetDomainPasswordInformation(s.Context(), &samr.GetDomainPasswordInformationRequest{})
	if err != nil {
		return fmt.Errorf("get password info: %w", err)
	}
	pw := resp.PasswordInformation
	out.Infof("[!] full domain query unavailable (%v); showing basic policy only", cause)
	out.KeyValues([][2]string{
		{"Minimum password length", strconv.FormatUint(uint64(pw.MinPasswordLength), 10)},
		{"Password properties", fmt.Sprintf("0x%08x", pw.PasswordProperties)},
		{"  flags", decodePwProps(pw.PasswordProperties)},
		{"Complexity enabled", yesNo(pw.PasswordProperties&0x1 != 0)},
	})
	return nil
}

var queryDomInfoCmd = &Command{
	Name:    "querydominfo",
	Aliases: []string{"getdominfo"},
	Usage:   "querydominfo",
	Help:    "Show domain general info: server role, account counts and force-logoff.",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		if err := s.EnsureSAMR(); err != nil {
			return err
		}
		h, _, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		info, err := s.Samr().QueryInformationDomain(s.Context(), &samr.QueryInformationDomainRequest{
			Domain:                 h,
			DomainInformationClass: samr.DomainInformationClassGeneralInformation,
		})
		if err != nil {
			return fmt.Errorf("query domain info: %w", err)
		}
		g, ok := info.Buffer.GetValue().(*samr.DomainGeneralInformation)
		if !ok || g == nil {
			return fmt.Errorf("unexpected domain info payload %T", info.Buffer.GetValue())
		}
		role := "member/standalone"
		switch g.DomainServerRole {
		case 2:
			role = "BDC (backup)"
		case 3:
			role = "PDC (primary)"
		}
		out.KeyValues([][2]string{
			{"Domain name", ustr(g.DomainName)},
			{"Server role", fmt.Sprintf("%s (%d)", role, g.DomainServerRole)},
			{"Users", strconv.FormatUint(uint64(g.UserCount), 10)},
			{"Groups", strconv.FormatUint(uint64(g.GroupCount), 10)},
			{"Aliases", strconv.FormatUint(uint64(g.AliasCount), 10)},
			{"Force logoff after", durFrom100ns(oldLarge(g.ForceLogoff))},
			{"OEM info", ustr(g.OEMInformation)},
		})
		return nil
	},
}
