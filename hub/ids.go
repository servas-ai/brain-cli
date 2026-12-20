package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

var idRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// PersonID is the first 16 hex characters of sha256("<tnt>/<sub>").
func PersonID(tnt, sub string) string {
	h := sha256.Sum256([]byte(tnt + "/" + sub))
	return hex.EncodeToString(h[:])[:16]
}
