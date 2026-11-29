package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"sentinel/api/internal/store"
)

func Generate() (raw, prefix, hash string, err error) {
	var b [24]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", "", err
	}
	raw = "sn_" + hex.EncodeToString(b[:])
	h := sha256.Sum256([]byte(raw))
	return raw, raw[:8], hex.EncodeToString(h[:]), nil
}

func HashOf(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func Validate(s *store.Memory, raw string) (store.APIKey, error) {
	raw = strings.TrimPrefix(raw, "Bearer ")
	h := HashOf(raw)
	for _, k := range s.Keys {
		if k.Hash == h {
			if k.Revoked {
				return store.APIKey{}, errors.New("revoked")
			}
			return k, nil
		}
	}
	return store.APIKey{}, errors.New("invalid")
}

func ValidateEnroll(s *store.Memory, raw string) (store.Enrollment, error) {
	raw = strings.TrimPrefix(raw, "Bearer ")
	h := HashOf(raw)
	for _, e := range s.Enroll {
		if e.TokenHash == h {
			if e.Revoked {
				return store.Enrollment{}, errors.New("revoked")
			}
			return e, nil
		}
	}
	return store.Enrollment{}, errors.New("invalid")
}
