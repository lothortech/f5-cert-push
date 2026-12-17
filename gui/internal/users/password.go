package users

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// MinPasswordLength is the shortest password accepted, in characters.
const MinPasswordLength = 14

// argon2id parameters (OWASP's second recommended profile: 64 MiB, 3 passes).
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// hashSem limits how many hashes run at once: each needs 64 MiB.
var hashSem = make(chan struct{}, 4)

func derive(pw string, salt []byte, t, m uint32, p uint8, n uint32) []byte {
	hashSem <- struct{}{}
	defer func() { <-hashSem }()
	return argon2.IDKey([]byte(pw), salt, t, m, p, n)
}

// HashPassword returns a PHC-format argon2id hash of pw.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := derive(pw, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword reports whether pw matches the encoded hash.
func VerifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	// refuse parameters that would let a damaged file exhaust memory
	if m < 8*1024 || m > 1024*1024 || t < 1 || t > 10 || p < 1 || p > 16 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 {
		return false
	}
	got := derive(pw, salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// CheckPassword applies the password policy: at least MinPasswordLength characters, any characters
// allowed, not a common password, not built from the user name, not a repeated or sequential pattern.
func CheckPassword(pw, username string) error {
	if !utf8.ValidString(pw) {
		return errors.New("the password is not valid text")
	}
	if n := utf8.RuneCountInString(pw); n < MinPasswordLength {
		return fmt.Errorf("the password must be at least %d characters (it is %d)", MinPasswordLength, n)
	}
	if utf8.RuneCountInString(pw) > 256 {
		return errors.New("the password is too long (at most 256 characters)")
	}
	for _, r := range pw {
		if r == 0 || (unicode.IsControl(r) && r != '\t') {
			return errors.New("the password contains a control character")
		}
	}
	folded := fold(pw)
	if folded == "" {
		return errors.New("the password must contain letters or digits")
	}
	if u := fold(username); len(u) >= 3 && strings.Contains(folded, u) {
		return errors.New("the password must not contain the user name")
	}
	if distinct(folded) < 6 {
		return errors.New("the password repeats too few different characters")
	}
	if isRepeating(folded) {
		return errors.New("the password is a repeated pattern")
	}
	if isSequence(folded) {
		return errors.New("the password is a keyboard or number sequence")
	}
	if isCommon(folded) {
		return errors.New("the password is too common: choose a longer phrase of your own")
	}
	return nil
}

// fold lower-cases and keeps letters and digits only.
func fold(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func distinct(s string) int {
	seen := map[rune]bool{}
	for _, r := range s {
		seen[r] = true
	}
	return len(seen)
}

// isRepeating: the whole string is one short unit repeated ("abcabcabc...").
func isRepeating(s string) bool {
	rs := []rune(s)
	for unit := 1; unit <= len(rs)/2; unit++ {
		ok := true
		for i := unit; i < len(rs); i++ {
			if rs[i] != rs[i-unit] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

var sequences = []string{
	"abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba",
	"01234567890123456789", "98765432109876543210",
	"qwertyuiopasdfghjklzxcvbnm", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc4rfv5tgb",
}

func isSequence(s string) bool {
	for _, q := range sequences {
		if strings.Contains(q, s) {
			return true
		}
	}
	return false
}

// isCommon reports whether the folded password is, or is little more than, a well-known one: the whole
// string, or a listed word with only digits added before or after it.
func isCommon(folded string) bool {
	if common[folded] {
		return true
	}
	base := strings.TrimRight(strings.TrimLeft(folded, "0123456789"), "0123456789")
	if base != "" && common[base] {
		return true
	}
	// a listed word repeated, or two listed words joined ("passwordpassword", "letmeinwelcome")
	for w := range common {
		if len(w) >= 4 && strings.HasPrefix(folded, w) {
			rest := strings.TrimLeft(folded[len(w):], "0123456789")
			if rest == "" || common[rest] || rest == w {
				return true
			}
		}
	}
	return false
}
