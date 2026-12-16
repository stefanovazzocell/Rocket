package rocket

import (
	"crypto/rand"
	"errors"
	"strings"
	"unicode/utf8"
)

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	ErrShareIDInvalidUTF8  = errors.New("rocket: share ID is not valid UTF-8")
	ErrShareIDLength       = errors.New("rocket: share ID must be between 4 and 256 UTF-8 bytes after normalization")
	ErrShareIDInvalidChars = errors.New("rocket: share ID may only contain RFC 3986 unreserved ASCII characters (A-Z, a-z, 0-9, -, _, ., ~)")
)

// GenerateShareID80 generates a standard 80-bit Crockford Base32 share ID
// formatted as xxxx-xxxx-xxxx-xxxx (19 characters).
func GenerateShareID80() (string, error) {
	return generateCrockfordGroups(4)
}

// GenerateShareID60 generates a compact 60-bit Crockford Base32 share ID
// formatted as xxxx-xxxx-xxxx (14 characters).
func GenerateShareID60() (string, error) {
	return generateCrockfordGroups(3)
}

// generateCrockfordGroups generates groups*4 Crockford Base32 characters
// (20 bits per 4-char group) with zero modulo bias.
func generateCrockfordGroups(groups int) (string, error) {
	// Each 4-char group is 20 bits; read 3 bytes (24 bits) or pack a bit stream.
	// Using 1 byte per char (& 0x1F) has zero modulo bias since 32 divides 256.
	totalChars := groups * 4
	raw := make([]byte, totalChars)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}

	var b strings.Builder
	b.Grow(totalChars + groups - 1)
	for i := range totalChars {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(crockfordAlphabet[raw[i]&0x1F])
	}
	clear(raw)
	return b.String(), nil
}

func isCrockfordInputChar(c byte) bool {
	if c >= '0' && c <= '9' {
		return true
	}
	if c >= 'A' && c <= 'Z' && c != 'U' {
		return true
	}
	if c >= 'a' && c <= 'z' && c != 'u' {
		return true
	}
	return false
}

// isCrockfordGrouped checks ^[0-9A-TV-Za-tv-z]{4}(?:-[0-9A-TV-Za-tv-z]{4}){2,3}$ in O(n) without regex.
func isCrockfordGrouped(s string) bool {
	n := len(s)
	if n != 14 && n != 19 {
		return false
	}
	for i := range n {
		if i%5 == 4 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		if !isCrockfordInputChar(s[i]) {
			return false
		}
	}
	return true
}

func isRFC3986Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

// IsValidShareIDChars reports whether s consists solely of RFC 3986 unreserved ASCII bytes
// (A-Z, a-z, 0-9, -, _, ., ~) using a linear byte scan.
func IsValidShareIDChars(s string) bool {
	for i := range len(s) {
		if !isRFC3986Unreserved(s[i]) {
			return false
		}
	}
	return true
}

// NormalizeShareID trims leading/trailing whitespace, validates length [4, 256] and
// RFC 3986 unreserved ASCII characters (A-Z, a-z, 0-9, -, _, ., ~), and applies
// Crockford Base32 canonicalization when matching the 12- or 16-char grouped format (excluding U/u).
func NormalizeShareID(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrShareIDInvalidUTF8
	}
	s := strings.Trim(raw, " \t\n\r\v\f")
	if len(s) < 4 || len(s) > 256 {
		return "", ErrShareIDLength
	}
	if !IsValidShareIDChars(s) {
		return "", ErrShareIDInvalidChars
	}
	if !isCrockfordGrouped(s) {
		return s, nil
	}

	buf := []byte(s)
	for i, c := range buf {
		if c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		buf[i] = c
	}
	return string(buf), nil
}
