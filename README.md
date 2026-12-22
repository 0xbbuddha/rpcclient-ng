# rpcclient-ng

A modern, offensive-oriented MS-RPC client for Active Directory enumeration, a
Go rewrite of Samba's `rpcclient`, shipped as a single static binary.

Samba's `rpcclient` is a fine tool, but it was built to *test* MS-RPC, not to
attack it: a blind REPL, raw structure dumps, no JSON, no RID cycling, and a
dependency on `samba-common-bin`. `rpcclient-ng` keeps the command names you
already know and reworks the tool for red-team use: it interprets results,
enriches them, and works around common access restrictions instead of stopping
at the first `NT_STATUS_ACCESS_DENIED`.

> **Not affiliated with the Samba project.** The command syntax intentionally
> mirrors `rpcclient` for muscle-memory compatibility; the implementation shares
> no code with it.

## Highlights

- **Single static binary**: no Python, no Samba, cross-compiles to Linux, Windows and macOS.
- **One-shot recon report**: `sweep` gathers domain, users, privileged group members and shares in a single command, and highlights the risky accounts (AS-REP roastable, password-not-required, delegation, descriptions).
- **Automatic fallbacks**: `enumdomusers` transparently switches to LSAT RID cycling when SAMR enumeration is denied.
- **Enriched output**: account-control flags are decoded to readable tags (`DISABLED`, `AS-REP_ROASTABLE`, `PWD_NEVER_EXPIRES`, `TRUSTED_FOR_DELEG`, ...) instead of raw hex.
- **Recon and abuse**: enumerate across SAMR, LSAT, LSA policy, Server and Workstation Service, then act with SAMR write operations (create/delete users, group membership).
- **Interactive shell** with tab-completion, plus a one-shot mode for scripting.
- **Table or JSON output** for piping into other tooling.
- **Modern authentication**: password, pass-the-hash, Kerberos from a ccache, and null sessions.

## Installation

Prebuilt static binaries for Linux, Windows and macOS (amd64/arm64) are attached
to each [release](https://github.com/0xbbuddha/rpcclient-ng/releases): download
the archive for your platform, extract it and run `rpcclient-ng`.

Or install with Go:

```sh
go install github.com/0xbbuddha/rpcclient-ng@latest
```

Or build from source (Go 1.27+):

```sh
git clone https://github.com/0xbbuddha/rpcclient-ng
cd rpcclient-ng
go build -o rpcclient-ng .
```

## Usage

```
rpcclient-ng [flags] <target>
```

| Flag | Description |
|------|-------------|
| `-u` | Username |
| `-p` | Password |
| `-H` | NT hash for pass-the-hash (`LM:NT` or bare `NT`) |
| `-d` | Domain (NetBIOS or FQDN) |
| `-k` | Use Kerberos auth from the ccache in `KRB5CCNAME` |
| `-N` | Null session (anonymous, no credentials) |
| `-dc-ip` | IP/host to connect to, keeping `<target>` as the Kerberos SPN name |
| `-c` | Run command(s) then exit: `"a; b"`, or `@file` / `@-` (stdin) for a script |
| `-json` | Emit output as JSON |
| `-no-seal` | Disable DCERPC packet privacy (sealing) |

`<target>` is the domain controller's hostname or IP.

Open an interactive shell:

```sh
rpcclient-ng -d corp.local -u j.doe -p 'Passw0rd!' dc01.corp.local
```

Run a single command and exit:

```sh
rpcclient-ng -d corp.local -u j.doe -p 'Passw0rd!' -c enumdomgroups dc01.corp.local
```

Pass-the-hash, JSON output:

```sh
rpcclient-ng -d corp.local -u j.doe -H aad3b435...:e19ccf75... -json -c querydispinfo dc01.corp.local
```

Kerberos (from a ccache):

```sh
export KRB5CCNAME=/path/to/j.doe.ccache
rpcclient-ng -k -c enumdomgroups dc01.corp.local
```

Kerberos requires, as usual: a valid TGT in the ccache pointed to by `KRB5CCNAME`,
a resolvable KDC (via `/etc/krb5.conf` and, on isolated networks, an `/etc/hosts`
entry for the DC), the target given as the DC FQDN (so the `cifs/<fqdn>` service
ticket matches), and the local clock within skew of the DC.

## Commands

### Recon report

| Command | Description |
|---------|-------------|
| `sweep` | Full recon in one command: domain info, password policy, users with risky-flag highlights (AS-REP roastable, password-not-required, delegation, descriptions), privileged group members and non-default shares. Sectioned text, or a structured object with `-json`. |

### Enumeration (SAMR)

| Command | Description |
|---------|-------------|
| `enumdomains` | List the SAM domains hosted by the server and their SIDs |
| `use <domain>` | Set the active domain used by enumeration commands |
| `enumdomusers` | Enumerate users; falls back to LSAT RID cycling if SAMR is denied |
| `enumdomcomputers` | Enumerate computer and interdomain-trust accounts (names ending in `$`) |
| `enumdomgroups` | Enumerate groups in the active domain |
| `enumdomaliases` | Enumerate aliases (local groups) in the active domain |
| `querydispinfo` | List users with description and decoded account-control flags |
| `dumpusers` | Dump every user with password-last-set, bad-password count, logons and flags (one query per user) |
| `queryuser <rid\|name>` | Show full user information: identity, timestamps, counts and decoded flags |
| `queryusergroups <rid\|name>` | List the groups a user is a member of |
| `querygroup <rid\|name>` | Show a group's name, description and member count |
| `querygroupmem <rid\|name>` | List the members of a group |
| `queryalias <rid\|name>` | Show an alias/local group's name, description and member count |
| `queryaliasmem <rid\|name>` | List the members of an alias/local group (full SIDs, resolved to names) |
| `querydominfo` | Domain general info: server role, account counts and force-logoff |
| `getdompwinfo` | Show the domain password policy (lengths, ages, complexity, lockout) |

### Translation (LSAT)

| Command | Description |
|---------|-------------|
| `lookupnames <name>...` | Translate account names to SIDs |
| `lookupsids <sid>...` | Translate SIDs to account names |
| `ridcycle [start] [end]` | Sweep RIDs against the domain SID and resolve them (default 500-1100) |

### Policy, trusts & rights (LSA)

| Command | Description |
|---------|-------------|
| `lsaquery` | Query LSA policy for account and DNS domain information (name, SID, forest) |
| `getusername` | Show the account name and domain of the authenticated user |
| `lsaenumtrustdom` | Enumerate trusted domains with direction, type and decoded attributes |
| `lsaenumprivs` | Enumerate the privileges known to the target's LSA, with their LUIDs |
| `lsaenumaccounts` | Enumerate the accounts holding LSA privileges or rights, resolved to names |
| `lsaenumacctrights <sid\|name>` | List the privileges and system-access rights held by one account |
| `lsaenumacctwithright <right>` | List the accounts that hold a given privilege or right (e.g. `SeDebugPrivilege`) |

### Host, shares & sessions (srvsvc / wkssvc)

| Command | Description |
|---------|-------------|
| `netservergetinfo` | Server identity, OS version and decoded server-type flags |
| `wkstagetinfo` | Workstation identity: computer name, LAN group and version |
| `netshareenum` | Enumerate the shared resources on the target |
| `netsessenum` | Enumerate the SMB sessions open on the target (admin-only) |
| `netwkstauserenum` | Enumerate the users logged on at the target (admin-only) |
| `rpcdump` | Dump every RPC endpoint registered with the endpoint mapper (EPM `ept_lookup` over TCP/135), with well-known interface names |
| `winreg <HIVE[\subkey]>` | Read a remote registry key over MS-RRP: its values (name, type, decoded data) and subkeys. HIVE is HKLM, HKCU, HKU, HKCR or HKCC |

Commands marked admin-only need membership in Administrators or Server
Operators (or an `SrvsvcSessionInfo` descriptor that grants access); a
standard domain account gets `ERROR_ACCESS_DENIED`, which the tool reports
verbatim rather than hiding.

### Coercion

| Command | Description |
|---------|-------------|
| `coerce <listener> [efsr\|rprn\|dfsnm\|fsrvp\|all]` | Trigger authentication from the target to `<listener>` via EFSR (PetitPotam), RPRN (PrinterBug), DFSNM (DFSCoerce) or FSRVP (ShadowCoerce); `all` tries each and reports per-vector |

Point `<listener>` at an NTLM relay or responder. The vectors target Windows
DCs; a Samba server implements none of them.

### Write operations (SAMR)

These modify the target directory and require a privileged account; a standard
account gets `ACCESS_DENIED`. Use them only within your authorized engagement.

| Command | Description |
|---------|-------------|
| `createdomuser <name>` | Create a user (created disabled and without a password) |
| `addcomputer <name> <password>` | Create a computer account and set its password (MachineAccountQuota abuse, like impacket `addcomputer`); a trailing `$` is added if missing |
| `deldomuser <rid\|name>` | Delete a user account, given its RID or account name |
| `enabledomuser <rid\|name>` | Enable an account (clears the `ACB_DISABLED` flag) |
| `disabledomuser <rid\|name>` | Disable an account (sets the `ACB_DISABLED` flag) |
| `setuserpass <rid\|name> <password>` | Reset a user's password (SAMR `SetInformationUser2`). See the note below |
| `changepass <user> <oldpass> <newpass>` | Change a user's password knowing the current one (`SamrUnicodeChangePasswordUser2`); needs no admin and handles "must change at next logon" |
| `addgroupmem <group> <user>` | Add a user to a domain group (e.g. RID 512 = Domain Admins); group and user may each be a RID or a name |
| `delgroupmem <group> <user>` | Remove a user from a domain group; group and user may each be a RID or a name |
| `addaliasmem <alias-rid> <member>` | Add a member to an alias/local group (e.g. Builtin Administrators). `<member>` is a full SID, a bare RID (expanded against the current domain), or an account name |
| `delaliasmem <alias-rid> <member>` | Remove a member from an alias/local group (same `<member>` forms as above) |

Where a command takes a name, a name containing spaces must be quoted, e.g.
`addgroupmem 'Domain Admins' j.doe`; single and double quotes work in both the
interactive shell and the `-c` one-shot.

A typical account-takeover chain is `createdomuser`, `setuserpass`,
`enabledomuser`, then add to a privileged group. **`setuserpass` caveat:** it
encrypts the password buffer with the connection's session key and works against
Windows DCs, but Samba rejects it over the sealed RPC connection this client
uses (Samba wants an unsealed, SMB-authenticated bind, which go-msrpc does not
expose). `createdomuser`/`enabledomuser`/`disabledomuser` work everywhere.

Aliases are accepted for the common ones: `audit`, `trusts`, `enumprivs`,
`enumaccounts`, `acctrights`, `acctwithright`, `serverinfo`, `wkstainfo`,
`shares`, `sessions`, `loggedon`, `aliasmem`, `whoami`, `enumcomputers`,
`samrdump`, `getdominfo`, `chgpass`, `addcomputeraccount`.

Type `help` in the shell for the full list, or `help <command>` for details.

## Example session

```
rpcclient-ng (CORP)> enumdomusers
[!] SAMR user enumeration denied by server; falling back to LSAT RID cycling (500-1500)
RID   Name             SID
----  ----             ----
500   CORP\Administrator   S-1-5-21-...-500
1109  CORP\svc_backup      S-1-5-21-...-1109

rpcclient-ng (CORP)> querydispinfo
RID   Name           Description                     Flags
----  ----           ----                            ----
500   Administrator  Built-in admin account          PWD_NEVER_EXPIRES
1109  svc_backup     Backup service                  PWD_NEVER_EXPIRES,AS-REP_ROASTABLE

rpcclient-ng (CORP)> netshareenum
Share    Type            Remark
----     ----            ----
IPC$     IPC (SPECIAL)   Remote IPC
SYSVOL   DISK            Logon server share
Backups  DISK            Nightly backups

rpcclient-ng (CORP)> lsaenumtrustdom
Name          FlatName  SID            Direction      Type     Attributes
----          ----      ----           ----           ----     ----
lab.corp      LAB       S-1-5-21-...   BIDIRECTIONAL  UPLEVEL  WITHIN_FOREST
partner.tld   PARTNER   S-1-5-21-...   INBOUND        UPLEVEL  FOREST_TRANSITIVE,QUARANTINED_DOMAIN

rpcclient-ng (CORP)> netservergetinfo
Name:         DC01
Platform:     NT (500)
OS version:   10.0
Server type:  WORKSTATION,SERVER,DOMAIN_CTRL,TIME_SOURCE,NT,DFS
Comment:
```

## Legal

`rpcclient-ng` is intended for authorized security testing, red-team engagements,
and educational use only. Only use it against systems you own or have explicit
written permission to test. You are responsible for complying with all
applicable laws; the authors accept no liability for misuse.

## Credits

Built on [`go-msrpc`](https://github.com/oiweiwei/go-msrpc) for the DCERPC,
SAMR, LSA, srvsvc and wkssvc protocol stacks, and
[`chzyer/readline`](https://github.com/chzyer/readline) for the interactive
shell. Inspired by Samba's `rpcclient`

## License

MIT.
