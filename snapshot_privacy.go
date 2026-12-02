package cloudnet

import (
	"bytes"
	"errors"
	"strings"
)

// Offline imports cross the same public-data boundary as provider projections.
// Reject inline secret material before writing any snapshot or index rows.
func validatePublicSnapshot(raw []byte) error {
	bad := errors.New("cloudnet: snapshot contains credential or private key material")
	if bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		return bad
	}
	var v any
	if err := decodeDocument(raw, &v); err != nil {
		return err
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			for k, item := range x {
				key := strings.ToLower(strings.ReplaceAll(k, "_", ""))
				switch key {
				case "privatekey", "sslpri", "signprivatekey", "encryptprivatekey", "accesskeysecret", "securitytoken", "password":
					if s, ok := item.(string); !ok || s != "" {
						return false
					}
				}
				if !walk(item) {
					return false
				}
			}
		case []any:
			for _, item := range x {
				if !walk(item) {
					return false
				}
			}
		}
		return true
	}
	if !walk(v) {
		return bad
	}
	return nil
}
