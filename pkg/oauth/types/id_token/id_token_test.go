package id_token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	altshiftCryptoEcdsa "github.com/altshiftab/utils_go/pkg/crypto/ecdsa"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token/authenticated_token"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token/authenticated_token/authenticated_token_config"
)

func newSigner(t *testing.T) *altshiftCryptoEcdsa.Method {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa generate key: %v", err)
	}
	method, err := altshiftCryptoEcdsa.New(privateKey, &privateKey.PublicKey)
	if err != nil || method == nil {
		t.Fatalf("ecdsa new: %v", err)
	}

	return method
}

func TestMint(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	now := time.Now().Truncate(time.Second)
	full := func() *Token {
		return &Token{
			Issuer:           "https://login.example.com",
			Subject:          "an-account",
			Audience:         "https://login.acme.example.com",
			IssuedAt:         now,
			ExpiresAt:        now.Add(5 * time.Minute),
			AuthenticatedAt:  now.Add(-time.Hour),
			Nonce:            "a-nonce",
			MethodReferences: []string{"ext", "mfa"},
			EmailAddress:     "member@example.com",
		}
	}

	testCases := []struct {
		name        string
		token       *Token
		wantPayload map[string]any
	}{
		{
			name:  "every claim",
			token: full(),
			wantPayload: map[string]any{
				"iss": "https://login.example.com", "sub": "an-account", "aud": "https://login.acme.example.com",
				"iat": float64(now.Unix()), "exp": float64(now.Add(5 * time.Minute).Unix()), "auth_time": float64(now.Add(-time.Hour).Unix()),
				"nonce": "a-nonce", "amr": []any{"ext", "mfa"}, "email": "member@example.com", "email_verified": true,
			},
		},
		{
			// A client that sent no nonce and asked no address, of a sign-in whose methods were not
			// recorded: none of the three is stated, rather than stated empty.
			name: "the optional claims left out",
			token: func() *Token {
				token := full()
				token.Nonce, token.MethodReferences, token.EmailAddress = "", nil, ""
				return token
			}(),
			wantPayload: map[string]any{
				"iss": "https://login.example.com", "sub": "an-account", "aud": "https://login.acme.example.com",
				"iat": float64(now.Unix()), "exp": float64(now.Add(5 * time.Minute).Unix()), "auth_time": float64(now.Add(-time.Hour).Unix()),
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			encoded, err := Mint(testCase.token, signer, "id-1")
			if err != nil {
				t.Fatalf("%s: mint: %v", testCase.name, err)
			}

			verified, err := authenticated_token.New(encoded, authenticated_token_config.WithSignatureVerifier(signer))
			if err != nil || verified == nil {
				t.Fatalf("%s: the token does not verify: %v", testCase.name, err)
			}
			if verified.Header["typ"] != Type || verified.Header["kid"] != "id-1" || verified.Header["alg"] != "ES256" {
				t.Errorf("%s: header %v", testCase.name, verified.Header)
			}
			if !reflect.DeepEqual(verified.Payload, testCase.wantPayload) {
				t.Errorf("%s: payload %v, want %v", testCase.name, verified.Payload, testCase.wantPayload)
			}
		})
	}
}

func TestMint_Refusals(t *testing.T) {
	t.Parallel()

	signer := newSigner(t)
	now := time.Now()
	valid := func() *Token {
		return &Token{
			Issuer: "https://login.example.com", Subject: "an-account", Audience: "a-client",
			IssuedAt: now, ExpiresAt: now.Add(time.Minute), AuthenticatedAt: now,
		}
	}

	testCases := []struct {
		name      string
		token     *Token
		noSigner  bool
		keyId     string
		wantNil   string
		wantEmpty string
	}{
		{name: "no token", keyId: "id-1", wantNil: "token"},
		{name: "no signer", token: valid(), noSigner: true, keyId: "id-1", wantNil: "signer"},
		{name: "no key id", token: valid(), wantEmpty: "key id"},
		{name: "no issuer", token: func() *Token { token := valid(); token.Issuer = ""; return token }(), keyId: "id-1", wantEmpty: "issuer"},
		{name: "no subject", token: func() *Token { token := valid(); token.Subject = ""; return token }(), keyId: "id-1", wantEmpty: "subject"},
		{name: "no audience", token: func() *Token { token := valid(); token.Audience = ""; return token }(), keyId: "id-1", wantEmpty: "audience"},
		{
			name:      "no time of sign-in",
			token:     func() *Token { token := valid(); token.AuthenticatedAt = time.Time{}; return token }(),
			keyId:     "id-1",
			wantEmpty: "times",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var tokenSigner = signer
			if testCase.noSigner {
				tokenSigner = nil
			}

			encoded, err := Mint(testCase.token, tokenSigner, testCase.keyId)
			if encoded != "" {
				t.Errorf("%s: minted %q", testCase.name, encoded)
			}
			if testCase.wantNil != "" {
				if nilError, ok := errors.AsType[*nil_error.Error](err); !ok || nilError.Field != testCase.wantNil {
					t.Errorf("%s: got %v, want nil %s", testCase.name, err, testCase.wantNil)
				}
				return
			}
			if emptyError, ok := errors.AsType[*empty_error.Error](err); !ok || emptyError.Field != testCase.wantEmpty {
				t.Errorf("%s: got %v, want empty %s", testCase.name, err, testCase.wantEmpty)
			}
		})
	}
}
