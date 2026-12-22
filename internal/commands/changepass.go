package commands

import (
	"crypto/des"
	"fmt"
	"unicode/utf16"

	"golang.org/x/crypto/md4"

	"github.com/0xbbuddha/rpcclient-ng/internal/output"
	"github.com/0xbbuddha/rpcclient-ng/internal/session"

	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	samr "github.com/oiweiwei/go-msrpc/msrpc/samr/samr/v1"
)

// ntowf is the NT one-way hash: MD4 of the UTF-16LE password.
func ntowf(password string) []byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

// desKeyFrom7 expands a 7-byte block into an 8-byte DES key with parity bits:
// the classic NTLM key schedule.
func desKeyFrom7(b []byte) []byte {
	k := []byte{
		b[0] >> 1,
		(b[0]&0x01)<<6 | b[1]>>2,
		(b[1]&0x03)<<5 | b[2]>>3,
		(b[2]&0x07)<<4 | b[3]>>4,
		(b[3]&0x0f)<<3 | b[4]>>5,
		(b[4]&0x1f)<<2 | b[5]>>6,
		(b[5]&0x3f)<<1 | b[6]>>7,
		b[6] & 0x7f,
	}
	for i := range k {
		k[i] <<= 1
	}
	return k
}

// encryptHashWithHash encrypts the 16-byte NT hash data with the 16-byte NT
// hash key as two DES-ECB blocks (MS-SAMR 2.2.11.1 / impacket SamEncryptNTLMHash).
func encryptHashWithHash(data, key []byte) ([]byte, error) {
	out := make([]byte, 16)
	for i, off := range []int{0, 7} {
		c, err := des.NewCipher(desKeyFrom7(key[off : off+7]))
		if err != nil {
			return nil, err
		}
		c.Encrypt(out[i*8:i*8+8], data[i*8:i*8+8])
	}
	return out, nil
}

var changePassCmd = &Command{
	Name:    "changepass",
	Aliases: []string{"chgpass"},
	Usage:   "changepass <user> <oldpass> <newpass>",
	Help:    "Change a user's password knowing the current one (SamrUnicodeChangePasswordUser2). Works for a normal user and for 'must change at next logon'; needs no admin.",
	Run: func(s *session.Session, out *output.Printer, args []string) error {
		if len(args) != 3 {
			return fmt.Errorf("usage: changepass <user> <oldpass> <newpass>")
		}
		if err := s.EnsureSAMR(); err != nil {
			return err
		}
		user, oldPass, newPass := args[0], args[1], args[2]
		oldNT, newNT := ntowf(oldPass), ntowf(newPass)
		newBlob, err := encryptPasswordRC4(oldNT, newPass)
		if err != nil {
			return err
		}
		oldEnc, err := encryptHashWithHash(oldNT, newNT)
		if err != nil {
			return err
		}
		_, err = s.Samr().UnicodeChangePasswordUser2(s.Context(), &samr.UnicodeChangePasswordUser2Request{
			ServerName:                         &dtyp.UnicodeString{Buffer: s.Config().Target},
			UserName:                           &dtyp.UnicodeString{Buffer: user},
			NewPasswordEncryptedWithOldNT:      &samr.EncryptedUserPassword{Buffer: newBlob},
			OldNTOWFPasswordEncryptedWithNewNT: &samr.EncryptedNTOWFPassword{Data: oldEnc},
		})
		if err != nil {
			return fmt.Errorf("change password for %q: %w", user, err)
		}
		out.Okf("password changed for %s", user)
		return nil
	},
}
