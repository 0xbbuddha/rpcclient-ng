package commands

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/0xbbuddha/rpcclient-ng/internal/output"
	"github.com/0xbbuddha/rpcclient-ng/internal/session"

	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	lsat "github.com/oiweiwei/go-msrpc/msrpc/lsat/lsarpc/v0"
	samr "github.com/oiweiwei/go-msrpc/msrpc/samr/samr/v1"
)

const samrRead = dtyp.AccessMaskMaximumAllowed

var enumDomainsCmd = &Command{
	Name:  "enumdomains",
	Usage: "enumdomains",
	Help:  "List the SAM domains hosted by the server and their SIDs.",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		if err := s.EnsureSAMR(); err != nil {
			return err
		}
		rows := [][]string{}
		for _, d := range s.Domains() {
			marker := ""
			if d.Name == s.CurrentDomain() {
				marker = "*"
			}
			rows = append(rows, []string{marker, d.Name, d.SID.String()})
		}
		out.Table([]string{"", "Domain", "SID"}, rows)
		return nil
	},
}

var useDomainCmd = &Command{
	Name:  "use",
	Usage: "use <domain>",
	Help:  "Set the active domain used by enumeration commands.",
	Run: func(s *session.Session, out *output.Printer, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("usage: use <domain>")
		}
		if err := s.SetCurrentDomain(args[0]); err != nil {
			return err
		}
		out.Infof("active domain: %s", s.CurrentDomain())
		return nil
	},
}

// enumEntries iterates a RID-enumeration SAMR call and returns all entries.
func enumEntries(
	s *session.Session,
	call func(enum uint32) ([]*samr.RIDEnumeration, uint32, uint32, error),
) ([]*samr.RIDEnumeration, error) {
	var all []*samr.RIDEnumeration
	for enum := uint32(0); ; {
		batch, next, count, err := call(enum)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if enum = next; enum == 0 || count == 0 {
			break
		}
	}
	return all, nil
}

func principalTable(s *session.Session, out *output.Printer, entries []*samr.RIDEnumeration, sid *dtyp.SID) {
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, []string{
			out.RID(strconv.FormatUint(uint64(e.RelativeID), 10)),
			e.Name.Buffer,
			sid.AddRelativeID(e.RelativeID).String(),
		})
	}
	principalTableRows(out, rows)
}

func principalTableRows(out *output.Printer, rows [][]string) {
	out.Table([]string{"RID", "Name", "SID"}, rows)
}

// userFallbackStart/End bound the LSAT RID sweep used when SAMR user
// enumeration is denied by the server.
const (
	userFallbackStart = 500
	userFallbackEnd   = 1500
)

var enumDomUsersCmd = &Command{
	Name:    "enumdomusers",
	Aliases: []string{"enumusers"},
	Usage:   "enumdomusers",
	Help:    "Enumerate user accounts; falls back to LSAT RID cycling if SAMR enumeration is denied.",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		h, sid, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		entries, err := enumEntries(s, func(enum uint32) ([]*samr.RIDEnumeration, uint32, uint32, error) {
			resp, err := s.Samr().EnumerateUsersInDomain(s.Context(), &samr.EnumerateUsersInDomainRequest{
				Domain:                 h,
				EnumerationContext:     enum,
				PreferredMaximumLength: 0xffffffff,
			})
			if err != nil {
				return nil, 0, 0, err
			}
			return resp.Buffer.Buffer, resp.EnumerationContext, resp.CountReturned, nil
		})
		if err == nil {
			principalTable(s, out, entries, sid)
			return nil
		}
		if !isAccessDenied(err) {
			return err
		}

		out.Infof("[!] SAMR user enumeration denied by server; falling back to LSAT RID cycling (%d-%d)",
			userFallbackStart, userFallbackEnd)
		results, ferr := CycleRIDs(s, userFallbackStart, userFallbackEnd)
		if ferr != nil {
			return fmt.Errorf("samr denied and RID cycling failed: %w", ferr)
		}
		rows := [][]string{}
		for _, r := range results {
			if r.Use != lsat.SIDNameUseTypeUser {
				continue
			}
			rows = append(rows, []string{
				strconv.FormatUint(uint64(r.RID), 10),
				r.Name,
				sid.AddRelativeID(r.RID).String(),
			})
		}
		principalTableRows(out, rows)
		return nil
	},
}

func isAccessDenied(err error) bool {
	return err != nil && strings.Contains(err.Error(), "STATUS_ACCESS_DENIED")
}

var dumpUsersCmd = &Command{
	Name:    "dumpusers",
	Aliases: []string{"samrdump"},
	Usage:   "dumpusers",
	Help:    "Dump every user with password-last-set, bad-password count, logons and flags (one SAMR query per user; slower on large domains).",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		h, _, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		entries, err := enumEntries(s, func(enum uint32) ([]*samr.RIDEnumeration, uint32, uint32, error) {
			resp, err := s.Samr().EnumerateUsersInDomain(s.Context(), &samr.EnumerateUsersInDomainRequest{
				Domain:                 h,
				EnumerationContext:     enum,
				PreferredMaximumLength: 0xffffffff,
			})
			if err != nil {
				return nil, 0, 0, err
			}
			return resp.Buffer.Buffer, resp.EnumerationContext, resp.CountReturned, nil
		})
		if err != nil {
			return err
		}
		rows := make([][]string, 0, len(entries))
		for _, e := range entries {
			rid := e.RelativeID
			ridStr := strconv.FormatUint(uint64(rid), 10)
			open, oerr := s.Samr().OpenUser(s.Context(), &samr.OpenUserRequest{
				Domain:        h,
				DesiredAccess: samrRead,
				UserID:        rid,
			})
			if oerr != nil {
				rows = append(rows, []string{out.RID(ridStr), e.Name.Buffer, "-", "-", "-", "-"})
				continue
			}
			a := queryUserAll(s, open.UserHandle)
			if a == nil {
				rows = append(rows, []string{out.RID(ridStr), e.Name.Buffer, "-", "-", "-", "-"})
				continue
			}
			badPwd := strconv.FormatUint(uint64(a.BadPasswordCount), 10)
			if a.BadPasswordCount > 0 {
				badPwd = out.Warn(badPwd)
			}
			rows = append(rows, []string{
				out.RID(ridStr),
				e.Name.Buffer,
				filetimeDate(oldLarge(a.PasswordLastSet)),
				badPwd,
				strconv.FormatUint(uint64(a.LogonCount), 10),
				out.Flags(decodeACB(a.UserAccountControl)),
			})
		}
		out.Table([]string{"RID", "Name", "PwdLastSet", "BadPwd", "Logons", "Flags"}, rows)
		return nil
	},
}

var enumDomComputersCmd = &Command{
	Name:    "enumdomcomputers",
	Aliases: []string{"enumcomputers"},
	Usage:   "enumdomcomputers",
	Help:    "Enumerate computer/trust accounts (SAMR users whose name ends in '$').",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		h, sid, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		entries, err := enumEntries(s, func(enum uint32) ([]*samr.RIDEnumeration, uint32, uint32, error) {
			resp, err := s.Samr().EnumerateUsersInDomain(s.Context(), &samr.EnumerateUsersInDomainRequest{
				Domain:                 h,
				EnumerationContext:     enum,
				PreferredMaximumLength: 0xffffffff,
			})
			if err != nil {
				return nil, 0, 0, err
			}
			return resp.Buffer.Buffer, resp.EnumerationContext, resp.CountReturned, nil
		})
		if err != nil {
			return err
		}
		machines := make([]*samr.RIDEnumeration, 0, len(entries))
		for _, e := range entries {
			if strings.HasSuffix(e.Name.Buffer, "$") {
				machines = append(machines, e)
			}
		}
		if len(machines) == 0 {
			out.Infof("no computer/trust accounts found")
			return nil
		}
		principalTable(s, out, machines, sid)
		return nil
	},
}

var enumDomGroupsCmd = &Command{
	Name:    "enumdomgroups",
	Aliases: []string{"enumgroups"},
	Usage:   "enumdomgroups",
	Help:    "Enumerate groups in the active domain.",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		h, sid, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		entries, err := enumEntries(s, func(enum uint32) ([]*samr.RIDEnumeration, uint32, uint32, error) {
			resp, err := s.Samr().EnumerateGroupsInDomain(s.Context(), &samr.EnumerateGroupsInDomainRequest{
				Domain:                 h,
				EnumerationContext:     enum,
				PreferredMaximumLength: 0xffffffff,
			})
			if err != nil {
				return nil, 0, 0, err
			}
			return resp.Buffer.Buffer, resp.EnumerationContext, resp.CountReturned, nil
		})
		if err != nil {
			return err
		}
		principalTable(s, out, entries, sid)
		return nil
	},
}

var enumDomAliasesCmd = &Command{
	Name:    "enumdomaliases",
	Aliases: []string{"enumaliases"},
	Usage:   "enumdomaliases",
	Help:    "Enumerate aliases (local groups) in the active domain.",
	Run: func(s *session.Session, out *output.Printer, _ []string) error {
		h, sid, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		entries, err := enumEntries(s, func(enum uint32) ([]*samr.RIDEnumeration, uint32, uint32, error) {
			resp, err := s.Samr().EnumerateAliasesInDomain(s.Context(), &samr.EnumerateAliasesInDomainRequest{
				Domain:                 h,
				EnumerationContext:     enum,
				PreferredMaximumLength: 0xffffffff,
			})
			if err != nil {
				return nil, 0, 0, err
			}
			return resp.Buffer.Buffer, resp.EnumerationContext, resp.CountReturned, nil
		})
		if err != nil {
			return err
		}
		principalTable(s, out, entries, sid)
		return nil
	},
}

var queryUserCmd = &Command{
	Name:  "queryuser",
	Usage: "queryuser <rid|name>",
	Help:  "Show account details (timestamps, bad-password count, flags) for a user, by RID or account name.",
	Run: func(s *session.Session, out *output.Printer, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("usage: queryuser <rid|name>")
		}
		h, sid, err := s.OpenCurrentDomain()
		if err != nil {
			return err
		}
		rid, err := resolvePrincipalRID(s, h, args[0])
		if err != nil {
			return err
		}
		open, err := s.Samr().OpenUser(s.Context(), &samr.OpenUserRequest{
			Domain:        h,
			DesiredAccess: samrRead,
			UserID:        rid,
		})
		if err != nil {
			return fmt.Errorf("open user %d: %w", rid, err)
		}
		// Rich path: AllInformation (level 21) carries timestamps and counters.
		// Fall back to General+Control when a restricted session is denied it.
		if a := queryUserAll(s, open.UserHandle); a != nil {
			out.KeyValues(userAllPairs(s, out, h, sid, rid, a))
			return nil
		}
		return queryUserGeneral(s, out, h, sid, rid, open.UserHandle)
	},
}

// queryUserAll fetches UserAllInformation (level 21); nil if unavailable.
func queryUserAll(s *session.Session, uh *samr.Handle) *samr.UserAllInformation {
	info, err := s.Samr().QueryInformationUser(s.Context(), &samr.QueryInformationUserRequest{
		UserHandle:           uh,
		UserInformationClass: samr.UserInformationClassAllInformation,
	})
	if err != nil || info.Buffer == nil {
		return nil
	}
	a, _ := info.Buffer.GetValue().(*samr.UserAllInformation)
	return a
}

func userAllPairs(s *session.Session, out *output.Printer, h *samr.Handle, sid *dtyp.SID, rid uint32, a *samr.UserAllInformation) [][2]string {
	pairs := [][2]string{
		{"RID", strconv.FormatUint(uint64(rid), 10)},
		{"SID", sid.AddRelativeID(rid).String()},
		{"Username", ustr(a.UserName)},
		{"Full name", ustr(a.FullName)},
		{"Primary group", primaryGroupLabel(s, h, a.PrimaryGroupID)},
		{"Admin comment", ustr(a.AdminComment)},
		{"Password last set", filetimeStr(oldLarge(a.PasswordLastSet))},
		{"Password must change", filetimeStr(oldLarge(a.PasswordMustChange))},
		{"Last logon", filetimeStr(oldLarge(a.LastLogon))},
		{"Last logoff", filetimeStr(oldLarge(a.LastLogoff))},
		{"Account expires", filetimeStr(oldLarge(a.AccountExpires))},
		{"Bad password count", strconv.FormatUint(uint64(a.BadPasswordCount), 10)},
		{"Logon count", strconv.FormatUint(uint64(a.LogonCount), 10)},
		{"Flags", out.Flags(decodeACB(a.UserAccountControl))},
	}
	// Recon paths: show only when the server populated them.
	for _, kv := range [][2]string{
		{"Home directory", ustr(a.HomeDirectory)},
		{"Logon script", ustr(a.ScriptPath)},
		{"Profile path", ustr(a.ProfilePath)},
		{"Workstations", ustr(a.WorkStations)},
	} {
		if kv[1] != "" {
			pairs = append(pairs, kv)
		}
	}
	return pairs
}

// queryUserGeneral is the fallback view (GeneralInformation + best-effort ACB)
// used when AllInformation is denied.
func queryUserGeneral(s *session.Session, out *output.Printer, h *samr.Handle, sid *dtyp.SID, rid uint32, uh *samr.Handle) error {
	info, err := s.Samr().QueryInformationUser(s.Context(), &samr.QueryInformationUserRequest{
		UserHandle:           uh,
		UserInformationClass: samr.UserInformationClassGeneralInformation,
	})
	if err != nil {
		return fmt.Errorf("query user %d: %w", rid, err)
	}
	g, ok := info.Buffer.GetValue().(*samr.UserGeneralInformation)
	if !ok || g == nil {
		return fmt.Errorf("unexpected user info payload %T", info.Buffer.GetValue())
	}
	pairs := [][2]string{
		{"RID", strconv.FormatUint(uint64(rid), 10)},
		{"SID", sid.AddRelativeID(rid).String()},
		{"Username", ustr(g.UserName)},
		{"Full name", ustr(g.FullName)},
		{"Primary group", primaryGroupLabel(s, h, g.PrimaryGroupID)},
		{"Admin comment", ustr(g.AdminComment)},
		{"User comment", ustr(g.UserComment)},
	}
	if ctl, err := s.Samr().QueryInformationUser(s.Context(), &samr.QueryInformationUserRequest{
		UserHandle:           uh,
		UserInformationClass: samr.UserInformationClassControlInformation,
	}); err == nil {
		if c, ok := ctl.Buffer.GetValue().(*samr.UserControlInformation); ok {
			pairs = append(pairs, [2]string{"Flags", out.Flags(decodeACB(c.UserAccountControl))})
		}
	}
	out.KeyValues(pairs)
	return nil
}

// wellKnownGroupRIDs names the built-in group RIDs a primary group is almost
// always one of, so they read correctly even when the server won't resolve
// them (e.g. an unauthenticated null session).
var wellKnownGroupRIDs = map[uint32]string{
	512: "Domain Admins", 513: "Domain Users", 514: "Domain Guests",
	515: "Domain Computers", 516: "Domain Controllers", 518: "Schema Admins",
	519: "Enterprise Admins", 520: "Group Policy Creator Owners",
	521: "Read-only Domain Controllers", 525: "Protected Users",
}

// primaryGroupLabel renders a primary-group RID as "Name (RID)", preferring a
// well-known name, then a server lookup, then the bare RID.
func primaryGroupLabel(s *session.Session, h *samr.Handle, rid uint32) string {
	ridStr := strconv.FormatUint(uint64(rid), 10)
	if n := wellKnownGroupRIDs[rid]; n != "" {
		return n + " (" + ridStr + ")"
	}
	if names, err := resolveRIDs(s, h, []uint32{rid}); err == nil {
		if n := names[rid]; n != "" {
			return n + " (" + ridStr + ")"
		}
	}
	return ridStr
}

func ustr(u *dtyp.UnicodeString) string {
	if u == nil {
		return ""
	}
	return u.Buffer
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
