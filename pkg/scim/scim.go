// Package scim is SCIM 2.0 (RFC 7643, RFC 7644) as an identity provider's provisioning service speaks
// it to a service provider: Microsoft Entra ID's foremost, which creates, updates, deactivates and
// deletes users and groups through it.
//
// The protocol is here, and what it provisions is not: the scim_endpoint package answers the
// requests and leaves every resource to a store of the service's (the store package), which decides
// what a user is to it, what may be changed and who is told. This package holds what they share: the
// media type, the schema URNs, the error a store refuses with, and the converter that writes errors as
// SCIM's error response rather than as a problem detail.
package scim

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	muxResponseError "github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	"github.com/altshiftab/utils_go/pkg/schema"
)

// ContentType is the media type of SCIM's requests and responses. Requests are taken as
// application/json too, which RFC 7644 Section 3.1 allows a client to send.
const ContentType = "application/scim+json"

// The URNs of the schemas and messages the package reads and writes.
const (
	SchemaUser                  = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup                 = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaEnterpriseUser        = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	SchemaServiceProviderConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	SchemaResourceType          = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	SchemaSchema                = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	MessageListResponse         = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	MessagePatchOp              = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	MessageError                = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// The resource types, as their names and their endpoints' last segment.
const (
	ResourceTypeUser  = "User"
	ResourceTypeGroup = "Group"
)

// The scimType values of RFC 7644 Section 3.12 a refusal can name.
const (
	ScimTypeInvalidFilter = "invalidFilter"
	ScimTypeTooMany       = "tooMany"
	ScimTypeUniqueness    = "uniqueness"
	ScimTypeMutability    = "mutability"
	ScimTypeInvalidSyntax = "invalidSyntax"
	ScimTypeInvalidPath   = "invalidPath"
	ScimTypeNoTarget      = "noTarget"
	ScimTypeInvalidValue  = "invalidValue"
)

// scimTypeExtension is where in a problem detail a refusal's scimType travels to the converter.
const scimTypeExtension = "scimType"

// Caller is who a request came from: the token it carried, as the token verifier knows it.
type Caller struct {
	TokenId   string
	TokenName string
}

// GetUser is the caller as the request log names it: by the token, there being no person behind the
// request.
func (caller *Caller) GetUser() *schema.User {
	if caller == nil {
		return nil
	}

	return &schema.User{Id: caller.TokenId, Name: caller.TokenName}
}

// Error is a refusal in SCIM's terms: the status, the scimType where one of RFC 7644's applies, and
// a detail for whoever reads the identity provider's provisioning log, which is where an
// administrator learns what to change.
type Error struct {
	Status   int
	ScimType string
	Detail   string
}

func (e *Error) Error() string {
	if e.ScimType == "" {
		return fmt.Sprintf("scim %d: %s", e.Status, e.Detail)
	}

	return fmt.Sprintf("scim %d %s: %s", e.Status, e.ScimType, e.Detail)
}

// NewError is a refusal; see Error.
func NewError(status int, scimType string, detail string) *Error {
	return &Error{Status: status, ScimType: scimType, Detail: detail}
}

// BadRequest is a 400 refusal with the scimType.
func BadRequest(scimType string, detail string) *Error {
	return NewError(http.StatusBadRequest, scimType, detail)
}

// NotFound is the 404 of a resource that is not there, or not there for this caller.
func NotFound(detail string) *Error {
	return NewError(http.StatusNotFound, "", detail)
}

// Conflict is the 409 of a value another resource has already.
func Conflict(detail string) *Error {
	return NewError(http.StatusConflict, ScimTypeUniqueness, detail)
}

// ResponseError is err as the mux answers it: a SCIM refusal in err answers with its status,
// scimType and detail; anything else is a server error.
func ResponseError(err error) *muxResponseError.ResponseError {
	if err == nil {
		return nil
	}

	scimError, ok := errors.AsType[*Error](err)
	if !ok || scimError == nil || scimError.Status < 400 || scimError.Status > 599 {
		return &muxResponseError.ResponseError{ServerError: err}
	}

	var options []problem_detail_config.Option
	if scimError.Detail != "" {
		options = append(options, problem_detail_config.WithDetail(scimError.Detail))
	}
	if scimError.ScimType != "" {
		options = append(options, problem_detail_config.WithExtension(map[string]any{scimTypeExtension: scimError.ScimType}))
	}

	responseError := &muxResponseError.ResponseError{
		ProblemDetail: problem_detail.New(scimError.Status, options...),
	}
	if scimError.Status >= 500 {
		responseError.ServerError = err
	} else {
		responseError.ClientError = err
	}

	return responseError
}

// errorResponse is RFC 7644 Section 3.12's error response. Its status is a string, as the RFC has it.
type errorResponse struct {
	Schemas  []string `json:"schemas"`
	ScimType string   `json:"scimType,omitzero"`
	Detail   string   `json:"detail,omitzero"`
	Status   string   `json:"status"`
}

// ConvertProblemDetail writes a problem detail as SCIM's error response, whatever the request
// accepted: an identity provider reads its errors in this shape alone.
func ConvertProblemDetail(
	detail *problem_detail.Detail,
	_ *altshiftHttpTypes.ContentNegotiation,
) ([]byte, string, error) {
	if detail == nil {
		return nil, "", nil
	}

	body := &errorResponse{
		Schemas: []string{MessageError},
		Detail:  detail.Detail,
		Status:  strconv.Itoa(detail.Status),
	}
	if body.Detail == "" {
		body.Detail = detail.Title
	}
	if body.Detail == "" {
		body.Detail = http.StatusText(detail.Status)
	}
	if scimType, ok := detail.Extension[scimTypeExtension].(string); ok {
		body.ScimType = scimType
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, "", altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (error response): %w", err), body)
	}

	return data, ContentType, nil
}

// ProblemDetailConverter is ConvertProblemDetail as the mux takes a converter.
var ProblemDetailConverter = muxResponseError.ProblemDetailConverterFunction(ConvertProblemDetail)
