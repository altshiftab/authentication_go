// Package jwks_endpoint serves the keys the authorization server signs its ID tokens with, as a JWK
// set (RFC 7517 section 5), at the jwks_uri its metadata names: what a client verifies an ID token
// by. A client fetches the set again for a key id it does not know, so a new key is rotated in by
// publishing it beside the old one before it signs anything.
package jwks_endpoint

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"slices"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key_set"
	"github.com/altshiftab/utils_go/pkg/utils"
)

const DefaultPath = "/oauth/jwks"

// ErrDuplicateKeyId is two keys of one key id, which a client could not tell apart.
var ErrDuplicateKeyId = fmt.Errorf("%w: two keys of one key id", altshiftErrors.ErrValidationError)

// ErrNotForSignatures is a key published for another use than signatures.
var ErrNotForSignatures = fmt.Errorf("%w: a key not for signatures", altshiftErrors.ErrValidationError)

type Endpoint struct {
	*initialization_endpoint.Endpoint
}

// Initialize has the endpoint publish the keys: the public halves of the ID token signers', each
// under the key id its tokens name. It refuses none, a nil one, one without a key id or key
// material, two of one key id, and one marked for another use than signatures.
func (e *Endpoint) Initialize(keys ...*key.Key) error {
	if len(keys) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("keys"))
	}

	var keyIds []string
	for _, publishedKey := range keys {
		if publishedKey == nil {
			return altshiftErrors.NewWithTrace(nil_error.New("key"))
		}
		if publishedKey.Kid == "" {
			return altshiftErrors.NewWithTrace(empty_error.New("key id"))
		}
		if utils.IsNil(publishedKey.Material) {
			return altshiftErrors.NewWithTrace(nil_error.New("key material"), publishedKey.Kid)
		}
		if publishedKey.Use != "" && publishedKey.Use != "sig" {
			return altshiftErrors.NewWithTrace(ErrNotForSignatures, publishedKey.Kid, publishedKey.Use)
		}
		if slices.Contains(keyIds, publishedKey.Kid) {
			return altshiftErrors.NewWithTrace(ErrDuplicateKeyId, publishedKey.Kid)
		}
		keyIds = append(keyIds, publishedKey.Kid)
	}

	body, err := json.Marshal(&key_set.KeySet{Keys: slices.Clone(keys)})
	if err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (key set): %w", err))
	}

	e.Handler = func(_ *http.Request, _ []byte) (*muxResponse.Response, *response_error.ResponseError) {
		return &muxResponse.Response{
			Body: body,
			Headers: []*muxResponse.HeaderEntry{
				{Name: "Content-Type", Value: "application/jwk-set+json"},
				// Short, so that a key taken out of the set stops being trusted soon after; a key put
				// in is fetched when a token names it, whatever is cached.
				{Name: "Cache-Control", Value: "public, max-age=300", Overwrite: true},
			},
		}, nil
	}

	e.Initialized = true

	return nil
}

func New() *Endpoint {
	return &Endpoint{
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:      DefaultPath,
				Method:    http.MethodGet,
				UrlParser: adapter.New(query_extractor.Empty),
				Public:    true,
				Hint:      &endpoint.Hint{OutputContentType: "application/jwk-set+json"},
			},
		},
	}
}
