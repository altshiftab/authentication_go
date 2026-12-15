package scim

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
)

var errTestDatabase = errors.New("the database is gone")

func TestResponseError(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		err             error
		wantNil         bool
		wantStatus      int
		wantServerError bool
		wantBody        string
	}{
		{name: "nil", err: nil, wantNil: true},
		{
			name:       "a refusal",
			err:        Conflict("The userName is taken."),
			wantStatus: http.StatusConflict,
			wantBody:   `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"scimType":"uniqueness","detail":"The userName is taken.","status":"409"}`,
		},
		{
			name:       "a refusal wrapped",
			err:        fmt.Errorf("create user: %w", NotFound("No such user.")),
			wantStatus: http.StatusNotFound,
			wantBody:   `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"No such user.","status":"404"}`,
		},
		{
			name:            "a server error",
			err:             errTestDatabase,
			wantStatus:      http.StatusInternalServerError,
			wantServerError: true,
			wantBody:        `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"Internal Server Error","status":"500"}`,
		},
		{
			name:            "a refusal of a server's status",
			err:             NewError(http.StatusServiceUnavailable, "", "Try later."),
			wantStatus:      http.StatusServiceUnavailable,
			wantServerError: true,
			wantBody:        `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"Try later.","status":"503"}`,
		},
		{
			name:            "a status that is no error",
			err:             NewError(http.StatusOK, "", "Fine."),
			wantStatus:      http.StatusInternalServerError,
			wantServerError: true,
			wantBody:        `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"Internal Server Error","status":"500"}`,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			responseError := ResponseError(testCase.err)
			if testCase.wantNil {
				if responseError != nil {
					t.Fatalf("%s: got %+v, want nil", testCase.name, responseError)
				}
				return
			}

			if (responseError.ServerError != nil) != testCase.wantServerError {
				t.Fatalf("%s: server error %v", testCase.name, responseError.ServerError)
			}
			if !testCase.wantServerError && responseError.ClientError == nil {
				t.Fatalf("%s: no client error", testCase.name)
			}

			detail, err := responseError.GetEffectiveProblemDetail()
			if err != nil || detail.Status != testCase.wantStatus {
				t.Fatalf("%s: got %+v, %v, want status %d", testCase.name, detail, err, testCase.wantStatus)
			}

			body, contentType, err := ConvertProblemDetail(detail, nil)
			if err != nil || contentType != ContentType || string(body) != testCase.wantBody {
				t.Fatalf("%s: got %s, %q, %v, want %s", testCase.name, body, contentType, err, testCase.wantBody)
			}
		})
	}
}

func TestConvertProblemDetail(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		detail *problem_detail.Detail
		want   string
	}{
		{name: "nil", detail: nil, want: ""},
		{
			name:   "the mux's own refusal, by status alone",
			detail: problem_detail.New(http.StatusTooManyRequests),
			want:   `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"Too Many Requests","status":"429"}`,
		},
		{
			name:   "a detail",
			detail: problem_detail.New(http.StatusUnsupportedMediaType, problem_detail_config.WithDetail("Expected JSON.")),
			want:   `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"detail":"Expected JSON.","status":"415"}`,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			body, _, err := ConvertProblemDetail(testCase.detail, nil)
			if err != nil || string(body) != testCase.want {
				t.Fatalf("%s: got %s, %v, want %s", testCase.name, body, err, testCase.want)
			}
			if testCase.want == "" {
				return
			}

			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatalf("%s: not JSON: %v", testCase.name, err)
			}
			if _, ok := decoded["status"].(string); !ok {
				t.Fatalf("%s: the status is not a string", testCase.name)
			}
		})
	}
}

func TestError(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		err  *Error
		want string
	}{
		{name: "with a scimType", err: BadRequest(ScimTypeInvalidFilter, "No."), want: "scim 400 invalidFilter: No."},
		{name: "without", err: NotFound("Gone."), want: "scim 404: Gone."},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := testCase.err.Error(); got != testCase.want {
				t.Fatalf("%s: got %q, want %q", testCase.name, got, testCase.want)
			}
		})
	}
}

func TestCaller_GetUser(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		caller   *Caller
		wantId   string
		wantName string
		wantNil  bool
	}{
		{name: "nil", caller: nil, wantNil: true},
		{name: "a token", caller: &Caller{TokenId: "t1", TokenName: "Entra"}, wantId: "t1", wantName: "Entra"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			user := testCase.caller.GetUser()
			if testCase.wantNil {
				if user != nil {
					t.Fatalf("%s: got %+v", testCase.name, user)
				}
				return
			}
			if user == nil || user.Id != testCase.wantId || user.Name != testCase.wantName {
				t.Fatalf("%s: got %+v", testCase.name, user)
			}
		})
	}
}
