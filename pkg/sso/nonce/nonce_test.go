package nonce

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestFromCodeVerifier(t *testing.T) {
	t.Parallel()

	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := sha256.Sum256([]byte(verifier))

	testCases := []struct {
		name   string
		a      string
		b      string
		wantEq bool
	}{
		{name: "the same verifier, the same nonce", a: FromCodeVerifier(verifier), b: FromCodeVerifier(verifier), wantEq: true},
		{name: "another verifier, another nonce", a: FromCodeVerifier(verifier), b: FromCodeVerifier(verifier + "x")},
		{name: "not the verifier's code challenge", a: FromCodeVerifier(verifier), b: base64.RawURLEncoding.EncodeToString(challenge[:])},
		{name: "not the verifier itself", a: FromCodeVerifier(verifier), b: verifier},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if (testCase.a == testCase.b) != testCase.wantEq {
				t.Errorf("%q and %q: equal %v, want %v", testCase.a, testCase.b, testCase.a == testCase.b, testCase.wantEq)
			}
		})
	}

	// Base64url without padding of 32 bytes: 43 characters, none of them outside the alphabet a
	// query parameter carries as it is.
	if got := FromCodeVerifier(verifier); len(got) != 43 {
		t.Errorf("length %d, want 43: %q", len(got), got)
	}
}
