package jwks_endpoint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/oauth/types/id_token"
	altshiftCryptoEcdsa "github.com/altshiftab/utils_go/pkg/crypto/ecdsa"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key_handler"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
)

// newKey is a signer and its public half as a JWK under the key id.
func newKey(t *testing.T, keyId string) (*altshiftCryptoEcdsa.Method, *key.Key) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa generate key: %v", err)
	}
	signer, err := altshiftCryptoEcdsa.New(privateKey, &privateKey.PublicKey)
	if err != nil || signer == nil {
		t.Fatalf("ecdsa new: %v", err)
	}
	published, err := key.NewFromPublicKey(&privateKey.PublicKey, "ES256", keyId, "sig")
	if err != nil || published == nil {
		t.Fatalf("key new from public key: %v", err)
	}

	return signer, published
}

// A client verifies the server's ID tokens by the published set, whichever of its keys signed them,
// as utils_go's key handler fetches it; and the set carries no private half.
func TestEndpoint_VerifiesIdTokens(t *testing.T) {
	t.Parallel()

	currentSigner, current := newKey(t, "id-1")
	nextSigner, next := newKey(t, "id-2")
	otherSigner, _ := newKey(t, "id-1")

	endpoint := New()
	if err := endpoint.Initialize(current, next); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	server := httptest.NewServer(muxPkg.New(endpoint.Endpoint.Endpoint))
	// Not deferred: the subtests are parallel and run after this function returns.
	t.Cleanup(server.Close)

	response, err := server.Client().Get(server.URL + DefaultPath) //nolint:noctx // A test's request, cancelled with the server.
	if err != nil || response == nil {
		t.Fatalf("get: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "application/jwk-set+json" {
		t.Errorf("content type %q", contentType)
	}
	if strings.Contains(string(body), `"d"`) || !strings.Contains(string(body), `"kid":"id-2"`) {
		t.Errorf("key set %s", body)
	}

	jwksUrl, err := url.Parse(server.URL + DefaultPath)
	if err != nil {
		t.Fatalf("url parse: %v", err)
	}
	handler, err := key_handler.New(jwksUrl)
	if err != nil {
		t.Fatalf("key handler new: %v", err)
	}
	verifier, err := authenticator.NewWithKeyHandler(handler)
	if err != nil {
		t.Fatalf("authenticator new with key handler: %v", err)
	}

	now := time.Now()
	mint := func(signer *altshiftCryptoEcdsa.Method, keyId string) string {
		encoded, err := id_token.Mint(&id_token.Token{
			Issuer: "https://login.example.com", Subject: "an-account", Audience: "a-client",
			IssuedAt: now, ExpiresAt: now.Add(time.Minute), AuthenticatedAt: now,
		}, signer, keyId)
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		return encoded
	}

	testCases := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{name: "the current key", token: mint(currentSigner, "id-1")},
		{name: "the next key", token: mint(nextSigner, "id-2")},
		{name: "another key under a published id", token: mint(otherSigner, "id-1"), wantErr: true},
		{name: "an unpublished id", token: mint(currentSigner, "id-3"), wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if _, err := verifier.Authenticate(t.Context(), testCase.token); (err != nil) != testCase.wantErr {
				t.Errorf("%s: authenticate: %v, want an error: %v", testCase.name, err, testCase.wantErr)
			}
		})
	}
}

func TestEndpoint_Initialize(t *testing.T) {
	t.Parallel()

	_, first := newKey(t, "id-1")
	_, second := newKey(t, "id-2")
	_, sameId := newKey(t, "id-1")
	_, noId := newKey(t, "")
	_, forEncryption := newKey(t, "id-3")
	forEncryption.Use = "enc"
	noMaterial := &key.Key{Kty: "EC", Kid: "id-4", Alg: "ES256", Use: "sig"}
	// What utils_go makes of a nil public key: material that is a nil pointer, which would publish a
	// key without its coordinates.
	nilMaterial, err := key.NewFromPublicKey((*ecdsa.PublicKey)(nil), "ES256", "id-6", "sig")
	if err != nil || nilMaterial == nil {
		t.Fatalf("key new from public key (nil): %v", err)
	}

	testCases := []struct {
		name      string
		keys      []*key.Key
		wantErr   error
		wantNil   string
		wantEmpty string
	}{
		{name: "one", keys: []*key.Key{first}},
		{name: "two", keys: []*key.Key{first, second}},
		{name: "none", wantEmpty: "keys"},
		{name: "a nil one", keys: []*key.Key{first, nil}, wantNil: "key"},
		{name: "one without an id", keys: []*key.Key{noId}, wantEmpty: "key id"},
		{name: "one without material", keys: []*key.Key{noMaterial}, wantNil: "key material"},
		{name: "one of a nil public key", keys: []*key.Key{nilMaterial}, wantNil: "key material"},
		{name: "two of one id", keys: []*key.Key{first, sameId}, wantErr: ErrDuplicateKeyId},
		{name: "one for encryption", keys: []*key.Key{forEncryption}, wantErr: ErrNotForSignatures},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			endpoint := New()
			err := endpoint.Initialize(testCase.keys...)

			switch {
			case testCase.wantErr != nil:
				if !errors.Is(err, testCase.wantErr) {
					t.Errorf("%s: got %v, want %v", testCase.name, err, testCase.wantErr)
				}
			case testCase.wantNil != "":
				if nilError, ok := errors.AsType[*nil_error.Error](err); !ok || nilError.Field != testCase.wantNil {
					t.Errorf("%s: got %v, want nil %s", testCase.name, err, testCase.wantNil)
				}
			case testCase.wantEmpty != "":
				if emptyError, ok := errors.AsType[*empty_error.Error](err); !ok || emptyError.Field != testCase.wantEmpty {
					t.Errorf("%s: got %v, want empty %s", testCase.name, err, testCase.wantEmpty)
				}
			default:
				if err != nil || !endpoint.Initialized || endpoint.Handler == nil {
					t.Errorf("%s: %v, initialized %v", testCase.name, err, endpoint.Initialized)
				}
			}
		})
	}
}
