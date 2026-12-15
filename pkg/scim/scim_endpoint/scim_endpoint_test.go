package scim_endpoint

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/patch"
	"github.com/altshiftab/authentication_go/pkg/scim/store"
	"github.com/altshiftab/authentication_go/pkg/scim/token"
	"github.com/altshiftab/authentication_go/pkg/scim/types/resource"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	altshiftHttpContext "github.com/altshiftab/utils_go/pkg/http/context"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
)

const (
	testOrigin = "https://login.example.test"
	testPrefix = "example_scim_"
)

// memoryStore is a store of users and groups in memory, which refuses as a store should: a user name
// taken, a member who is not a user.
type memoryStore struct {
	mutex       sync.Mutex
	users       map[string]*resource.User
	groups      map[string]*resource.Group
	members     map[string]map[string]bool
	nextId      int
	tokens      map[string]*scim.Caller
	verifyErr   error
	withMembers []bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		users:   make(map[string]*resource.User),
		groups:  make(map[string]*resource.Group),
		members: make(map[string]map[string]bool),
		tokens:  make(map[string]*scim.Caller),
	}
}

// addToken is a token the store admits.
func (s *memoryStore) addToken(name string) string {
	tokenString, hash := token.Generate(testPrefix)
	s.tokens[string(hash)] = &scim.Caller{TokenId: "id-" + name, TokenName: name}
	return tokenString
}

func (s *memoryStore) Verify(_ context.Context, tokenHash []byte) (*scim.Caller, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.verifyErr != nil {
		return nil, s.verifyErr
	}
	caller, ok := s.tokens[string(tokenHash)]
	if !ok {
		return nil, fmt.Errorf("%w: unknown", token.ErrRefused)
	}
	return caller, nil
}

var testTime = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

var (
	errUnexpectedCondition = errors.New("unexpected condition")
	errTestDatabase        = errors.New("the database is gone")
)

func (s *memoryStore) id() string {
	s.nextId++
	return fmt.Sprintf("00000000-0000-0000-0000-%012d", s.nextId)
}

func (s *memoryStore) CreateUser(_ context.Context, _ *scim.Caller, user *resource.User) (*resource.User, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	for _, existing := range s.users {
		if strings.EqualFold(existing.UserName, user.UserName) {
			return nil, scim.Conflict("The userName is taken.")
		}
	}
	if user.WorkEmail() == "" {
		return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "A work address is required.")
	}

	created := *user
	created.Id = s.id()
	created.Schemas = nil
	active := user.IsActive()
	created.Active = &active
	created.Meta = &resource.Meta{Created: &testTime, LastModified: &testTime}
	s.users[created.Id] = &created

	copied := created
	return &copied, nil
}

func (s *memoryStore) ReadUser(_ context.Context, id string) (*resource.User, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	user, ok := s.users[id]
	if !ok {
		return nil, scim.NotFound("No such user.")
	}
	copied := *user
	return &copied, nil
}

func (s *memoryStore) ListUsers(_ context.Context, query *store.Query) (*store.Page[*resource.User], error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	var matched []*resource.User
	for _, user := range s.users {
		matches := true
		for _, condition := range query.Conditions {
			switch condition.Attribute {
			case FilterUserName:
				matches = matches && strings.EqualFold(user.UserName, condition.Value.(string))
			case FilterActive:
				matches = matches && user.IsActive() == condition.Value.(bool)
			case FilterEmail:
				matches = matches && strings.EqualFold(user.WorkEmail(), condition.Value.(string))
			default:
				return nil, fmt.Errorf("%w: %q", errUnexpectedCondition, condition.Attribute)
			}
		}
		if matches {
			copied := *user
			matched = append(matched, &copied)
		}
	}
	slices.SortFunc(matched, func(a, b *resource.User) int { return strings.Compare(a.Id, b.Id) })

	page := &store.Page[*resource.User]{TotalResults: len(matched)}
	start := query.StartIndex - 1
	if start < len(matched) {
		page.Resources = matched[start:min(start+query.Count, len(matched))]
	}

	return page, nil
}

func (s *memoryStore) UpdateUser(_ context.Context, _ *scim.Caller, id string, change *patch.UserChange) (*resource.User, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	user, ok := s.users[id]
	if !ok {
		return nil, scim.NotFound("No such user.")
	}
	updated := *user
	if change.Active != nil {
		updated.Active = change.Active
	}
	if change.DisplayName != nil {
		updated.DisplayName = *change.DisplayName
	}
	if change.WorkEmail != nil {
		if *change.WorkEmail == "" {
			return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "A work address is required.")
		}
		updated.Emails = []*resource.Email{{Type: resource.EmailTypeWork, Value: *change.WorkEmail}}
	}
	s.users[id] = &updated

	copied := updated
	return &copied, nil
}

func (s *memoryStore) DeleteUser(_ context.Context, _ *scim.Caller, id string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if _, ok := s.users[id]; !ok {
		return scim.NotFound("No such user.")
	}
	delete(s.users, id)
	for _, members := range s.members {
		delete(members, id)
	}
	return nil
}

func (s *memoryStore) groupWithMembers(group *resource.Group, withMembers bool) *resource.Group {
	copied := *group
	copied.Members = nil
	if withMembers {
		copied.Members = []*resource.Member{}
		for _, id := range slices.Sorted(func(yield func(string) bool) {
			for id := range s.members[group.Id] {
				if !yield(id) {
					return
				}
			}
		}) {
			copied.Members = append(copied.Members, &resource.Member{Value: id})
		}
	}
	return &copied
}

func (s *memoryStore) CreateGroup(_ context.Context, _ *scim.Caller, group *resource.Group) (*resource.Group, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	members := make(map[string]bool)
	for _, member := range group.Members {
		if _, ok := s.users[member.Value]; !ok {
			return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "No such user: "+member.Value)
		}
		members[member.Value] = true
	}

	created := *group
	created.Id = s.id()
	created.Schemas = nil
	created.Members = nil
	created.Meta = &resource.Meta{Created: &testTime, LastModified: &testTime}
	s.groups[created.Id] = &created
	s.members[created.Id] = members

	return s.groupWithMembers(&created, true), nil
}

func (s *memoryStore) ReadGroup(_ context.Context, id string, withMembers bool) (*resource.Group, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.withMembers = append(s.withMembers, withMembers)
	group, ok := s.groups[id]
	if !ok {
		return nil, scim.NotFound("No such group.")
	}
	return s.groupWithMembers(group, withMembers), nil
}

func (s *memoryStore) ListGroups(_ context.Context, query *store.Query) (*store.Page[*resource.Group], error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.withMembers = append(s.withMembers, query.WithMembers)
	page := &store.Page[*resource.Group]{}
	for _, group := range s.groups {
		matches := true
		for _, condition := range query.Conditions {
			matches = matches && condition.Attribute == FilterDisplayName && strings.EqualFold(group.DisplayName, condition.Value.(string))
		}
		if matches {
			page.Resources = append(page.Resources, s.groupWithMembers(group, query.WithMembers))
		}
	}
	page.TotalResults = len(page.Resources)
	if query.Count == 0 {
		page.Resources = nil
	}

	return page, nil
}

func (s *memoryStore) UpdateGroup(_ context.Context, _ *scim.Caller, id string, change *patch.GroupChange) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	group, ok := s.groups[id]
	if !ok {
		return scim.NotFound("No such group.")
	}
	for _, memberId := range slices.Concat(change.AddMembers, change.Members) {
		if _, ok := s.users[memberId]; !ok {
			return scim.BadRequest(scim.ScimTypeInvalidValue, "No such user: "+memberId)
		}
	}

	if change.DisplayName != nil {
		group.DisplayName = *change.DisplayName
	}
	members := s.members[id]
	if members == nil || change.ReplaceMembers {
		members = make(map[string]bool)
		for _, memberId := range change.Members {
			members[memberId] = true
		}
	}
	for _, memberId := range change.AddMembers {
		members[memberId] = true
	}
	for _, memberId := range change.RemoveMembers {
		delete(members, memberId)
	}
	s.members[id] = members

	return nil
}

func (s *memoryStore) DeleteGroup(_ context.Context, _ *scim.Caller, id string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if _, ok := s.groups[id]; !ok {
		return scim.NotFound("No such group.")
	}
	delete(s.groups, id)
	delete(s.members, id)
	return nil
}

// recorder keeps the records the endpoint makes.
type recorder struct {
	mutex   sync.Mutex
	records []*Record
}

func (r *recorder) record(_ context.Context, record *Record) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.records = append(r.records, record)
}

// testService is an endpoint in a mux, with its store, a token it admits, and its records.
type testService struct {
	mux      *muxPkg.Mux
	store    *memoryStore
	token    string
	recorder *recorder
}

func newTestService(t *testing.T, withGroups bool) *testService {
	t.Helper()

	memory := newMemoryStore()
	records := &recorder{}

	var groups store.GroupStore
	if withGroups {
		groups = memory
	}

	endpoint := New("")
	endpoint.MaxUserBodyBytes = 1024
	endpoint.MaxGroupBodyBytes = 4096
	if err := endpoint.Initialize(testOrigin, testPrefix, memory, memory, groups, records.record); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	mux := muxPkg.New()
	for _, initialized := range endpoint.Endpoints() {
		if !initialized.Initialized {
			t.Fatal("an endpoint is not initialized")
		}
		mux.Add(initialized.Endpoint)
	}
	// What a service sets for its other endpoints, which the SCIM endpoint's own converter overrides.
	mux.ProblemDetailConverter = response_error.ProblemDetailConverterFunction(
		func(*problem_detail.Detail, *altshiftHttpTypes.ContentNegotiation) ([]byte, string, error) {
			return []byte("<html>"), "text/html", nil
		},
	)

	return &testService{mux: mux, store: memory, token: memory.addToken("Entra"), recorder: records}
}

type testRequest struct {
	method      string
	path        string
	body        string
	contentType string
	headers     http.Header
	// noToken sends the request without the service's token.
	noToken bool
	// chunked sends the body without its length, as the server hands on a chunked one.
	chunked bool
}

func (service *testService) serve(t *testing.T, request *testRequest) *httptest.ResponseRecorder {
	t.Helper()

	httpRequest := httptest.NewRequestWithContext(t.Context(), request.method, request.path, strings.NewReader(request.body))
	if request.chunked {
		httpRequest.ContentLength = -1
		httpRequest.TransferEncoding = []string{"chunked"}
	}
	if request.body != "" {
		contentType := request.contentType
		if contentType == "" {
			contentType = scim.ContentType
		}
		httpRequest.Header.Set("Content-Type", contentType)
	}
	if !request.noToken {
		httpRequest.Header.Set("Authorization", "Bearer "+service.token)
	}
	for name, values := range request.headers {
		httpRequest.Header.Del(name)
		for _, value := range values {
			httpRequest.Header.Add(name, value)
		}
	}

	recorder := httptest.NewRecorder()
	service.mux.ServeHTTP(recorder, httpRequest)
	return recorder
}

// scimError is the error a response carries, checked to be in SCIM's format.
func scimError(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()

	if contentType := recorder.Header().Get("Content-Type"); contentType != scim.ContentType {
		t.Fatalf("an error of the type %q: %s", contentType, recorder.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("an error that is not JSON: %v: %s", err, recorder.Body.String())
	}
	if schemas, _ := body["schemas"].([]any); len(schemas) != 1 || schemas[0] != scim.MessageError {
		t.Fatalf("an error without the error schema: %s", recorder.Body.String())
	}
	if status, _ := body["status"].(string); status != strconv.Itoa(recorder.Code) {
		t.Fatalf("an error whose status %v is not the response's %d", body["status"], recorder.Code)
	}

	return body
}

func decode[T any](t *testing.T, recorder *httptest.ResponseRecorder) T {
	t.Helper()

	var value T
	if err := json.Unmarshal(recorder.Body.Bytes(), &value); err != nil {
		t.Fatalf("decode: %v: %s", err, recorder.Body.String())
	}
	return value
}

func TestEndpoint_Authentication(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)
	revoked, _ := token.Generate(testPrefix)

	testCases := []struct {
		name          string
		headers       http.Header
		noToken       bool
		verifyErr     bool
		wantStatus    int
		wantChallenge bool
	}{
		{name: "the token admitted", wantStatus: http.StatusOK},
		{name: "the scheme in another case", headers: http.Header{"Authorization": {"bearer " + service.token}}, wantStatus: http.StatusOK},
		{name: "no token", noToken: true, wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "two tokens", headers: http.Header{"Authorization": {"Bearer " + service.token, "Bearer " + service.token}}, wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "another scheme", headers: http.Header{"Authorization": {"Basic " + service.token}}, wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "a malformed token", headers: http.Header{"Authorization": {"Bearer " + testPrefix + "short"}}, wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "a token not known", headers: http.Header{"Authorization": {"Bearer " + revoked}}, wantStatus: http.StatusUnauthorized, wantChallenge: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder := service.serve(t, &testRequest{
				method:  http.MethodGet,
				path:    "/scim/v2/ServiceProviderConfig",
				headers: testCase.headers,
				noToken: testCase.noToken,
			})
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("%s: got %d, want %d: %s", testCase.name, recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantStatus == http.StatusOK {
				return
			}

			body := scimError(t, recorder)
			if body["detail"] != "The token is not valid." {
				t.Errorf("%s: detail %v", testCase.name, body["detail"])
			}
			if challenge := recorder.Header().Get("WWW-Authenticate"); testCase.wantChallenge && !strings.HasPrefix(challenge, "Bearer") {
				t.Errorf("%s: challenge %q", testCase.name, challenge)
			}
		})
	}
}

func TestEndpoint_VerifierFailure(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)
	service.store.verifyErr = errTestDatabase

	recorder := service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Users"})
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("got %d, want 500", recorder.Code)
	}
	scimError(t, recorder)
}

func TestEndpoint_Routing(t *testing.T) {
	t.Parallel()

	withGroups := newTestService(t, true)
	withoutGroups := newTestService(t, false)

	testCases := []struct {
		name       string
		service    *testService
		method     string
		path       string
		wantStatus int
		wantAllow  string
	}{
		{name: "the base path", service: withGroups, method: http.MethodGet, path: "/scim/v2", wantStatus: http.StatusNotFound},
		{name: "the base path with a slash", service: withGroups, method: http.MethodGet, path: "/scim/v2/", wantStatus: http.StatusNotFound},
		{name: "an unknown collection", service: withGroups, method: http.MethodGet, path: "/scim/v2/Devices", wantStatus: http.StatusNotFound},
		{name: "below a resource", service: withGroups, method: http.MethodGet, path: "/scim/v2/Users/1/x", wantStatus: http.StatusNotFound},
		{name: "a configuration by id", service: withGroups, method: http.MethodGet, path: "/scim/v2/ServiceProviderConfig/x", wantStatus: http.StatusNotFound},
		{name: "groups where none are kept", service: withoutGroups, method: http.MethodGet, path: "/scim/v2/Groups", wantStatus: http.StatusNotFound},
		{name: "a user not there", service: withGroups, method: http.MethodGet, path: "/scim/v2/Users/nope", wantStatus: http.StatusNotFound},
		{name: "a collection in another case", service: withGroups, method: http.MethodGet, path: "/scim/v2/users", wantStatus: http.StatusOK},
		{name: "a collection with a slash", service: withGroups, method: http.MethodGet, path: "/scim/v2/Users/", wantStatus: http.StatusOK},
		{name: "HEAD as GET", service: withGroups, method: http.MethodHead, path: "/scim/v2/Users", wantStatus: http.StatusOK},
		{name: "a collection deleted", service: withGroups, method: http.MethodDelete, path: "/scim/v2/Users", wantStatus: http.StatusMethodNotAllowed, wantAllow: "GET, POST"},
		{name: "a resource posted to", service: withGroups, method: http.MethodPost, path: "/scim/v2/Groups/1", wantStatus: http.StatusMethodNotAllowed, wantAllow: "DELETE, GET, PATCH"},
		{name: "a schema posted to", service: withGroups, method: http.MethodPost, path: "/scim/v2/Schemas", wantStatus: http.StatusMethodNotAllowed, wantAllow: "GET"},
		{name: "a user put", service: withGroups, method: http.MethodPut, path: "/scim/v2/Users/1", wantStatus: http.StatusNotImplemented},
		{name: "a group put", service: withGroups, method: http.MethodPut, path: "/scim/v2/Groups/1", wantStatus: http.StatusNotImplemented},
		{name: "a method no endpoint has", service: withGroups, method: http.MethodTrace, path: "/scim/v2/Users", wantStatus: http.StatusMethodNotAllowed},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			body := ""
			if testCase.method == http.MethodPost || testCase.method == http.MethodPut {
				body = "{}"
			}
			recorder := testCase.service.serve(t, &testRequest{method: testCase.method, path: testCase.path, body: body})
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("%s: got %d, want %d: %s", testCase.name, recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantStatus >= 400 && testCase.method != http.MethodTrace {
				scimError(t, recorder)
			}
			if testCase.wantAllow != "" && recorder.Header().Get("Allow") != testCase.wantAllow {
				t.Errorf("%s: Allow %q, want %q", testCase.name, recorder.Header().Get("Allow"), testCase.wantAllow)
			}
		})
	}
}

// Entra's Test Connection looks up a user name no one has, and expects an empty list.
func TestEndpoint_TestConnection(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)
	filter := url.QueryEscape(`userName eq "non-existent user"`)
	recorder := service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Users?filter=" + filter})
	if recorder.Code != http.StatusOK {
		t.Fatalf("got %d: %s", recorder.Code, recorder.Body.String())
	}

	want := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":0,"startIndex":1,"itemsPerPage":0,"Resources":[]}`
	if body := recorder.Body.String(); body != want {
		t.Fatalf("got %s, want %s", body, want)
	}
	if contentType := recorder.Header().Get("Content-Type"); contentType != scim.ContentType {
		t.Fatalf("Content-Type %q", contentType)
	}
	if cacheControl := recorder.Header().Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("Cache-Control %q", cacheControl)
	}
}

const testUserBody = `{
	"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
	"externalId": "e1",
	"userName": "u1@example.com",
	"active": true,
	"emails": [{"primary": true, "type": "work", "value": "u1@example.com"}],
	"meta": {"resourceType": "User"},
	"name": {"formatted": "Given Family", "familyName": "Family", "givenName": "Given"},
	"roles": []
}`

// A user and a group through their lives, as Entra provisions them, and the records made of it.
func TestEndpoint_Lifecycle(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)

	// Created.
	recorder := service.serve(t, &testRequest{method: http.MethodPost, path: "/scim/v2/Users", body: testUserBody})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create user: %d: %s", recorder.Code, recorder.Body.String())
	}
	user := decode[*resource.User](t, recorder)
	location := testOrigin + "/scim/v2/Users/" + user.Id
	if recorder.Header().Get("Location") != location || user.Meta == nil || user.Meta.Location != location || user.Meta.ResourceType != scim.ResourceTypeUser {
		t.Fatalf("create user: Location %q, meta %+v", recorder.Header().Get("Location"), user.Meta)
	}
	if !slices.Equal(user.Schemas, []string{scim.SchemaUser}) || user.Active == nil || !*user.Active || user.WorkEmail() != "u1@example.com" {
		t.Fatalf("create user: %s", recorder.Body.String())
	}

	// Created again, under the same name.
	recorder = service.serve(t, &testRequest{method: http.MethodPost, path: "/scim/v2/Users", body: strings.Replace(testUserBody, `"u1@example.com",`, `"U1@EXAMPLE.COM",`, 1)})
	if recorder.Code != http.StatusConflict || scimError(t, recorder)["scimType"] != scim.ScimTypeUniqueness {
		t.Fatalf("create user again: %d: %s", recorder.Code, recorder.Body.String())
	}

	// Found by its name.
	recorder = service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Users?filter=" + url.QueryEscape(`userName eq "u1@example.com"`)})
	list := decode[*resource.ListResponse](t, recorder)
	if recorder.Code != http.StatusOK || list.TotalResults != 1 || len(list.Resources) != 1 {
		t.Fatalf("find user: %d: %s", recorder.Code, recorder.Body.String())
	}

	// Deactivated.
	recorder = service.serve(t, &testRequest{
		method: http.MethodPatch,
		path:   "/scim/v2/Users/" + user.Id,
		body:   `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":false}]}`,
	})
	updated := decode[*resource.User](t, recorder)
	if recorder.Code != http.StatusOK || updated.Active == nil || *updated.Active {
		t.Fatalf("deactivate user: %d: %s", recorder.Code, recorder.Body.String())
	}

	// Its address removed, which the store refuses.
	recorder = service.serve(t, &testRequest{
		method: http.MethodPatch,
		path:   "/scim/v2/Users/" + user.Id,
		body:   `{"Operations":[{"op":"Remove","path":"emails[type eq \"work\"].value"}]}`,
	})
	if recorder.Code != http.StatusBadRequest || scimError(t, recorder)["scimType"] != scim.ScimTypeInvalidValue {
		t.Fatalf("remove address: %d: %s", recorder.Code, recorder.Body.String())
	}

	// A group with the user in it.
	recorder = service.serve(t, &testRequest{
		method: http.MethodPost,
		path:   "/scim/v2/Groups",
		body:   `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g-e1","displayName":"Group1","meta":{"resourceType":"Group"},"members":[{"value":"` + user.Id + `"}]}`,
	})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create group: %d: %s", recorder.Code, recorder.Body.String())
	}
	group := decode[*resource.Group](t, recorder)
	if len(group.Members) != 1 || group.Members[0].Value != user.Id || group.Members[0].Ref != testOrigin+"/scim/v2/Users/"+user.Id || group.Members[0].Type != scim.ResourceTypeUser {
		t.Fatalf("create group: %s", recorder.Body.String())
	}

	// Found by its name, without members, as Entra looks.
	recorder = service.serve(t, &testRequest{
		method: http.MethodGet,
		path:   "/scim/v2/Groups?excludedAttributes=members&filter=" + url.QueryEscape(`displayName eq "Group1"`),
	})
	if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), "members") || !strings.Contains(recorder.Body.String(), `"totalResults":1`) {
		t.Fatalf("find group: %d: %s", recorder.Code, recorder.Body.String())
	}
	if last := service.store.withMembers[len(service.store.withMembers)-1]; last {
		t.Fatal("find group: the store was asked for members")
	}

	// Read whole, and without members.
	recorder = service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Groups/" + group.Id})
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"members":[{"value":"`+user.Id) {
		t.Fatalf("read group: %d: %s", recorder.Code, recorder.Body.String())
	}
	recorder = service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Groups/" + group.Id + "?excludedAttributes=members"})
	if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), "members") {
		t.Fatalf("read group without members: %d: %s", recorder.Code, recorder.Body.String())
	}

	// A member removed: 204, nothing in the body.
	recorder = service.serve(t, &testRequest{
		method: http.MethodPatch,
		path:   "/scim/v2/Groups/" + group.Id,
		body:   `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Remove","path":"members","value":[{"value":"` + user.Id + `"}]}]}`,
	})
	if recorder.Code != http.StatusNoContent || recorder.Body.Len() != 0 {
		t.Fatalf("remove member: %d: %s", recorder.Code, recorder.Body.String())
	}

	// A member added who is not a user.
	recorder = service.serve(t, &testRequest{
		method: http.MethodPatch,
		path:   "/scim/v2/Groups/" + group.Id,
		body:   `{"Operations":[{"op":"Add","path":"members","value":[{"value":"nobody"}]}]}`,
	})
	if recorder.Code != http.StatusBadRequest || scimError(t, recorder)["scimType"] != scim.ScimTypeInvalidValue {
		t.Fatalf("add a member who is not a user: %d: %s", recorder.Code, recorder.Body.String())
	}

	// Deleted, and gone.
	recorder = service.serve(t, &testRequest{method: http.MethodDelete, path: "/scim/v2/Users/" + user.Id})
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("delete user: %d: %s", recorder.Code, recorder.Body.String())
	}
	recorder = service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Users/" + user.Id})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("read deleted user: %d: %s", recorder.Code, recorder.Body.String())
	}
	recorder = service.serve(t, &testRequest{method: http.MethodDelete, path: "/scim/v2/Groups/" + group.Id})
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("delete group: %d: %s", recorder.Code, recorder.Body.String())
	}

	type recordSummary struct {
		action       string
		resourceType string
		resourceId   string
		failed       bool
		request      string
	}
	var got []recordSummary
	for _, record := range service.recorder.records {
		if record.Caller == nil || record.Caller.TokenName != "Entra" {
			t.Fatalf("a record without the caller: %+v", record)
		}
		got = append(got, recordSummary{
			action:       record.Action,
			resourceType: record.ResourceType,
			resourceId:   record.ResourceId,
			failed:       record.Err != nil,
			request:      fmt.Sprintf("%T", record.Request),
		})
	}
	want := []recordSummary{
		{action: ActionCreate, resourceType: scim.ResourceTypeUser, resourceId: user.Id, request: "*resource.User"},
		{action: ActionCreate, resourceType: scim.ResourceTypeUser, failed: true, request: "*resource.User"},
		{action: ActionUpdate, resourceType: scim.ResourceTypeUser, resourceId: user.Id, request: "*patch.UserChange"},
		{action: ActionUpdate, resourceType: scim.ResourceTypeUser, resourceId: user.Id, failed: true, request: "*patch.UserChange"},
		{action: ActionCreate, resourceType: scim.ResourceTypeGroup, resourceId: group.Id, request: "*resource.Group"},
		{action: ActionUpdate, resourceType: scim.ResourceTypeGroup, resourceId: group.Id, request: "*patch.GroupChange"},
		{action: ActionUpdate, resourceType: scim.ResourceTypeGroup, resourceId: group.Id, failed: true, request: "*patch.GroupChange"},
		{action: ActionDelete, resourceType: scim.ResourceTypeUser, resourceId: user.Id, request: "<nil>"},
		{action: ActionDelete, resourceType: scim.ResourceTypeGroup, resourceId: group.Id, request: "<nil>"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("records:\ngot  %+v\nwant %+v", got, want)
	}
}

func TestEndpoint_Bodies(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)

	testCases := []struct {
		name         string
		method       string
		path         string
		body         string
		contentType  string
		chunked      bool
		wantStatus   int
		wantScimType string
	}{
		{name: "as application/json", method: http.MethodPost, path: "/scim/v2/Users", body: strings.ReplaceAll(testUserBody, "u1@", "json@"), contentType: "application/json; charset=utf-8", wantStatus: http.StatusCreated},
		{name: "of another type", method: http.MethodPost, path: "/scim/v2/Users", body: testUserBody, contentType: "text/plain", wantStatus: http.StatusUnsupportedMediaType},
		{name: "of no type", method: http.MethodPatch, path: "/scim/v2/Users/1", body: `{}`, contentType: ";", wantStatus: http.StatusUnsupportedMediaType},
		{name: "empty", method: http.MethodPost, path: "/scim/v2/Users", wantStatus: http.StatusUnsupportedMediaType},
		{name: "not JSON", method: http.MethodPost, path: "/scim/v2/Users", body: `{"userName":`, wantStatus: http.StatusBadRequest, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "without a user name", method: http.MethodPost, path: "/scim/v2/Users", body: `{"emails":[{"type":"work","value":"x@example.com"}]}`, wantStatus: http.StatusBadRequest, wantScimType: scim.ScimTypeInvalidValue},
		{name: "a group without a name", method: http.MethodPost, path: "/scim/v2/Groups", body: `{"externalId":"x"}`, wantStatus: http.StatusBadRequest, wantScimType: scim.ScimTypeInvalidValue},
		{name: "a group with a nameless member", method: http.MethodPost, path: "/scim/v2/Groups", body: `{"displayName":"x","members":[{}]}`, wantStatus: http.StatusBadRequest, wantScimType: scim.ScimTypeInvalidValue},
		{name: "a user larger than a user is", method: http.MethodPost, path: "/scim/v2/Users", body: `{"userName":"` + strings.Repeat("a", 2000) + `"}`, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "larger than any request is, refused by the mux", method: http.MethodPost, path: "/scim/v2/Groups", body: `{"displayName":"` + strings.Repeat("a", 5000) + `"}`, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "a PATCH of another message", method: http.MethodPatch, path: "/scim/v2/Users/1", body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"op":"add","path":"displayName","value":"x"}]}`, wantStatus: http.StatusBadRequest, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "a PATCH of a user not there", method: http.MethodPatch, path: "/scim/v2/Users/1", body: `{"Operations":[{"op":"add","path":"displayName","value":"x"}]}`, wantStatus: http.StatusNotFound},
		{name: "a PATCH of a group not there", method: http.MethodPatch, path: "/scim/v2/Groups/1", body: `{"Operations":[{"op":"add","path":"displayName","value":"x"}]}`, wantStatus: http.StatusNotFound},
		{name: "a group's PATCH refused", method: http.MethodPatch, path: "/scim/v2/Groups/1", body: `{"Operations":[{"op":"remove","path":"displayName"}]}`, wantStatus: http.StatusBadRequest, wantScimType: scim.ScimTypeInvalidValue},
		{name: "a GET with a body", method: http.MethodGet, path: "/scim/v2/Users", body: `{}`, wantStatus: http.StatusRequestEntityTooLarge},
		// A body sent chunked comes without a length, and is read like one that has it.
		{name: "chunked", method: http.MethodPost, path: "/scim/v2/Users", body: strings.ReplaceAll(testUserBody, "u1@", "chunked@"), chunked: true, wantStatus: http.StatusCreated},
		{name: "a chunked PATCH of a user not there", method: http.MethodPatch, path: "/scim/v2/Users/1", body: `{"Operations":[{"op":"add","path":"displayName","value":"x"}]}`, chunked: true, wantStatus: http.StatusNotFound},
		{name: "chunked, larger than any request is", method: http.MethodPost, path: "/scim/v2/Groups", body: `{"displayName":"` + strings.Repeat("a", 5000) + `"}`, chunked: true, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "a chunked GET with a body", method: http.MethodGet, path: "/scim/v2/Users", body: `{}`, chunked: true, wantStatus: http.StatusRequestEntityTooLarge},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder := service.serve(t, &testRequest{
				method:      testCase.method,
				path:        testCase.path,
				body:        testCase.body,
				contentType: testCase.contentType,
				chunked:     testCase.chunked,
			})
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("%s: got %d, want %d: %s", testCase.name, recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantStatus < 400 {
				return
			}
			if body := scimError(t, recorder); body["scimType"] != nil && body["scimType"] != testCase.wantScimType || body["scimType"] == nil && testCase.wantScimType != "" {
				t.Fatalf("%s: scimType %v, want %q", testCase.name, body["scimType"], testCase.wantScimType)
			}
		})
	}
}

func TestEndpoint_Paging(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)
	for i := range 3 {
		body := strings.ReplaceAll(testUserBody, "u1@", fmt.Sprintf("p%d@", i))
		if recorder := service.serve(t, &testRequest{method: http.MethodPost, path: "/scim/v2/Users", body: body}); recorder.Code != http.StatusCreated {
			t.Fatalf("create user %d: %d: %s", i, recorder.Code, recorder.Body.String())
		}
	}

	testCases := []struct {
		name             string
		query            string
		wantStatus       int
		wantTotal        int
		wantStartIndex   int
		wantItemsPerPage int
	}{
		{name: "everything", query: "", wantStatus: http.StatusOK, wantTotal: 3, wantStartIndex: 1, wantItemsPerPage: 3},
		{name: "the total alone", query: "count=0", wantStatus: http.StatusOK, wantTotal: 3, wantStartIndex: 1, wantItemsPerPage: 0},
		{name: "a negative count is none", query: "count=-5", wantStatus: http.StatusOK, wantTotal: 3, wantStartIndex: 1, wantItemsPerPage: 0},
		{name: "the second page of one", query: "startIndex=2&count=1", wantStatus: http.StatusOK, wantTotal: 3, wantStartIndex: 2, wantItemsPerPage: 1},
		{name: "a start below 1 is 1", query: "startIndex=-3&count=2", wantStatus: http.StatusOK, wantTotal: 3, wantStartIndex: 1, wantItemsPerPage: 2},
		{name: "past the end", query: "startIndex=10", wantStatus: http.StatusOK, wantTotal: 3, wantStartIndex: 10, wantItemsPerPage: 0},
		{name: "filtered", query: "filter=" + url.QueryEscape(`emails[type eq "work"].value eq "P1@example.com"`), wantStatus: http.StatusOK, wantTotal: 1, wantStartIndex: 1, wantItemsPerPage: 1},
		{name: "a start that is no number", query: "startIndex=x", wantStatus: http.StatusBadRequest},
		{name: "a count that is no number", query: "count=x", wantStatus: http.StatusBadRequest},
		{name: "a filter not supported", query: "filter=" + url.QueryEscape(`userName sw "p"`), wantStatus: http.StatusBadRequest},
		// A pair that cannot be decoded, which URL.Query would leave out, answering with every user.
		{name: "a filter that cannot be decoded", query: `filter=userName%20eq%20"100%"`, wantStatus: http.StatusBadRequest},
		{name: "a count that cannot be decoded", query: "count=%zz", wantStatus: http.StatusBadRequest},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder := service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Users?" + testCase.query})
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("%s: got %d, want %d: %s", testCase.name, recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantStatus != http.StatusOK {
				scimError(t, recorder)
				return
			}

			list := decode[*resource.ListResponse](t, recorder)
			if list.TotalResults != testCase.wantTotal || list.StartIndex != testCase.wantStartIndex || list.ItemsPerPage != testCase.wantItemsPerPage || len(list.Resources) != testCase.wantItemsPerPage {
				t.Fatalf("%s: got %s", testCase.name, recorder.Body.String())
			}
		})
	}
}

// A creation answers with the attributes asked for, as a read does (RFC 7644 Section 3.9).
func TestEndpoint_CreatedAsAsked(t *testing.T) {
	t.Parallel()

	service := newTestService(t, true)

	recorder := service.serve(t, &testRequest{method: http.MethodPost, path: "/scim/v2/Users?attributes=userName", body: testUserBody})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create user: %d: %s", recorder.Code, recorder.Body.String())
	}
	user := decode[*resource.User](t, recorder)
	if user.Id == "" || user.UserName != "u1@example.com" || len(user.Emails) != 0 || user.Name != nil {
		t.Fatalf("create user: got %s, want its user name alone", recorder.Body.String())
	}
	if recorder.Header().Get("Location") != testOrigin+"/scim/v2/Users/"+user.Id {
		t.Fatalf("create user: Location %q", recorder.Header().Get("Location"))
	}

	recorder = service.serve(t, &testRequest{
		method: http.MethodPost,
		path:   "/scim/v2/Groups?excludedAttributes=members",
		body:   `{"displayName":"Group1","members":[{"value":"` + user.Id + `"}]}`,
	})
	if recorder.Code != http.StatusCreated {
		t.Fatalf("create group: %d: %s", recorder.Code, recorder.Body.String())
	}
	group := decode[*resource.Group](t, recorder)
	if group.Id == "" || group.DisplayName != "Group1" || strings.Contains(recorder.Body.String(), "members") {
		t.Fatalf("create group: got %s, want it without its members", recorder.Body.String())
	}

	// The members left out of the answer are the group's all the same.
	recorder = service.serve(t, &testRequest{method: http.MethodGet, path: "/scim/v2/Groups/" + group.Id})
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"members":[{"value":"`+user.Id) {
		t.Fatalf("read group: %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestEndpoint_Discovery(t *testing.T) {
	t.Parallel()

	withGroups := newTestService(t, true)
	withoutGroups := newTestService(t, false)

	testCases := []struct {
		name         string
		service      *testService
		path         string
		wantStatus   int
		wantContains []string
		wantAbsent   []string
	}{
		{name: "the configuration", service: withGroups, path: "/scim/v2/ServiceProviderConfig", wantStatus: http.StatusOK, wantContains: []string{`"location":"https://login.example.test/scim/v2/ServiceProviderConfig"`, `"maxResults":200`}},
		{name: "the resource types", service: withGroups, path: "/scim/v2/ResourceTypes", wantStatus: http.StatusOK, wantContains: []string{`"totalResults":2`, `"endpoint":"/Users"`, `"endpoint":"/Groups"`}},
		{name: "the resource types without groups", service: withoutGroups, path: "/scim/v2/ResourceTypes", wantStatus: http.StatusOK, wantContains: []string{`"totalResults":1`}, wantAbsent: []string{"/Groups"}},
		{name: "a resource type", service: withGroups, path: "/scim/v2/ResourceTypes/User", wantStatus: http.StatusOK, wantContains: []string{`"location":"https://login.example.test/scim/v2/ResourceTypes/User"`}},
		{name: "a resource type not served", service: withoutGroups, path: "/scim/v2/ResourceTypes/Group", wantStatus: http.StatusNotFound},
		{name: "the schemas", service: withGroups, path: "/scim/v2/Schemas", wantStatus: http.StatusOK, wantContains: []string{`"totalResults":2`, `"id":"urn:ietf:params:scim:schemas:core:2.0:User"`}},
		{name: "a schema", service: withGroups, path: "/scim/v2/Schemas/" + scim.SchemaGroup, wantStatus: http.StatusOK, wantContains: []string{`"name":"members"`}},
		{name: "a schema not known", service: withGroups, path: "/scim/v2/Schemas/urn:x", wantStatus: http.StatusNotFound},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder := testCase.service.serve(t, &testRequest{method: http.MethodGet, path: testCase.path})
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("%s: got %d, want %d: %s", testCase.name, recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantStatus != http.StatusOK {
				scimError(t, recorder)
				return
			}
			for _, want := range testCase.wantContains {
				if !strings.Contains(recorder.Body.String(), want) {
					t.Errorf("%s: %s does not contain %s", testCase.name, recorder.Body.String(), want)
				}
			}
			for _, absent := range testCase.wantAbsent {
				if strings.Contains(recorder.Body.String(), absent) {
					t.Errorf("%s: %s contains %s", testCase.name, recorder.Body.String(), absent)
				}
			}
		})
	}
}

func TestEndpoint_Initialize(t *testing.T) {
	t.Parallel()

	memory := newMemoryStore()

	testCases := []struct {
		name     string
		basePath string
		origin   string
		prefix   string
		verifier store.TokenVerifier
		users    store.UserStore
		wantErr  bool
	}{
		{name: "everything given", origin: testOrigin, prefix: testPrefix, verifier: memory, users: memory},
		{name: "no origin", prefix: testPrefix, verifier: memory, users: memory, wantErr: true},
		{name: "no prefix", origin: testOrigin, verifier: memory, users: memory, wantErr: true},
		{name: "no verifier", origin: testOrigin, prefix: testPrefix, users: memory, wantErr: true},
		{name: "no user store", origin: testOrigin, prefix: testPrefix, verifier: memory, wantErr: true},
		{name: "a typed nil user store", origin: testOrigin, prefix: testPrefix, verifier: memory, users: (*memoryStore)(nil), wantErr: true},
		{name: "a relative base path", basePath: "scim", origin: testOrigin, prefix: testPrefix, verifier: memory, users: memory, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			endpoint := New(testCase.basePath)
			if endpoints := endpoint.Endpoints(); len(endpoints) == 0 || endpoints[0].Initialized {
				t.Fatalf("%s: the endpoints before Initialize: %+v", testCase.name, endpoints)
			}

			err := endpoint.Initialize(testCase.origin, testCase.prefix, testCase.verifier, testCase.users, nil, nil)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("%s: got %v, want an error: %v", testCase.name, err, testCase.wantErr)
			}
			if err != nil {
				return
			}

			endpoints := endpoint.Endpoints()
			var methods []string
			for _, initialized := range endpoints {
				if !initialized.Initialized || !initialized.Subtree || initialized.Path != DefaultBasePath || initialized.ProblemDetailConverter == nil {
					t.Fatalf("%s: endpoint %+v", testCase.name, initialized.Endpoint)
				}
				methods = append(methods, initialized.Method)
			}
			slices.Sort(methods)
			if !slices.Equal(methods, []string{http.MethodDelete, http.MethodGet, http.MethodPatch, http.MethodPost, http.MethodPut}) {
				t.Fatalf("%s: methods %v", testCase.name, methods)
			}
		})
	}
}

// logged is the request's log line as the extractor writes it: the query, the bodies both ways and the
// token, at the path.
func logged(t *testing.T, extractor *http_context_extractor.Extractor, method string, target string, body string) string {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), method, testOrigin+target, nil)
	request.Header.Set("Content-Type", "application/scim+json")
	request.Header.Set("Authorization", "Bearer "+testPrefix+"a-made-up-token")
	httpContext := &altshiftHttpTypes.HttpContext{
		Request:     request,
		RequestBody: []byte(body),
		Response: &http.Response{
			StatusCode: http.StatusNotFound,
			Header:     http.Header{"Content-Type": {"application/scim+json"}},
		},
		ResponseBody: []byte(body),
	}

	record := slog.NewRecord(time.Now(), slog.LevelWarn, "A client error occurred.", 0)
	if err := extractor.Handle(altshiftHttpContext.WithHttpContextValue(t.Context(), httpContext), &record); err != nil {
		t.Fatalf("handle: %v", err)
	}
	var builder strings.Builder
	record.Attrs(func(attr slog.Attr) bool {
		builder.WriteString(attr.String())
		return true
	})
	return builder.String()
}

// The log leaves out the filter, the bodies and the token wherever the endpoint answers: below the
// base path, and at the base path itself, which the mux routes to it too.
func TestEndpoint_Masking(t *testing.T) {
	t.Parallel()

	// The local part is looked for, which the log writes alike whether the address is escaped or not.
	const localPart, address = "someone", "someone@example.com"
	filterQuery := "?filter=" + url.QueryEscape(`userName eq "`+address+`"`)
	body := `{"userName":"` + address + `"}`

	testCases := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{name: "a lookup", method: http.MethodGet, target: "/scim/v2/Users" + filterQuery},
		{name: "a lookup at the base path", method: http.MethodGet, target: "/scim/v2" + filterQuery},
		{name: "a creation", method: http.MethodPost, target: "/scim/v2/Users", body: body},
		{name: "a creation at the base path", method: http.MethodPost, target: "/scim/v2", body: body},
		{name: "a creation at the base path with a slash", method: http.MethodPost, target: "/scim/v2/", body: body},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			unmasked := logged(t, http_context_extractor.New(), testCase.method, testCase.target, testCase.body)
			if !strings.Contains(unmasked, localPart) {
				t.Fatalf("%s: the log writes nothing to mask: %s", testCase.name, unmasked)
			}

			extractor := http_context_extractor.New()
			if err := log_masking.Apply(extractor, New("/scim/v2/")); err != nil {
				t.Fatalf("%s: log masking apply: %v", testCase.name, err)
			}
			masked := logged(t, extractor, testCase.method, testCase.target, testCase.body)
			if strings.Contains(masked, localPart) || strings.Contains(masked, "a-made-up-token") {
				t.Errorf("%s: the log writes the address or the token: %s", testCase.name, masked)
			}
		})
	}
}
