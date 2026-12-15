// Package scim_endpoint serves SCIM 2.0 (RFC 7644) to an identity provider: users and groups, kept by
// the service's stores, and the discovery documents.
//
// The endpoint answers for everything below its base path, /scim/v2 unless said otherwise, as one
// subtree endpoint of the mux per method: SCIM's paths carry ids the mux cannot name, and every
// answer -- the mux's own refusals among them, a 401 or a 413 -- has to be in SCIM's error format,
// which an identity provider's provisioning log shows its administrator.
//
// Every request carries a bearer token, the discovery documents' included, which the service's
// TokenVerifier admits. The endpoint calls the service's record function once for every request that
// would change a resource, after the store has answered, whatever the answer; reads are not
// recorded.
//
// What it does not do: PUT (Entra ID sends none; answered 501), bulk operations, sorting and ETags,
// which the service provider configuration says.
package scim_endpoint

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/filter"
	"github.com/altshiftab/authentication_go/pkg/scim/patch"
	"github.com/altshiftab/authentication_go/pkg/scim/projection"
	"github.com/altshiftab/authentication_go/pkg/scim/store"
	"github.com/altshiftab/authentication_go/pkg/scim/token"
	"github.com/altshiftab/authentication_go/pkg/scim/types/discovery"
	"github.com/altshiftab/authentication_go/pkg/scim/types/resource"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader/body_setting"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	muxTypesRateLimiting "github.com/altshiftab/utils_go/pkg/http/mux/types/rate_limiting"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	muxUtils "github.com/altshiftab/utils_go/pkg/http/mux/utils"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	"github.com/altshiftab/utils_go/pkg/http/types/www_authenticate"
	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/altshiftab/utils_go/pkg/utils"
)

const (
	// DefaultBasePath is where the endpoint answers, and what an administrator enters, after the
	// service's origin, as the identity provider's tenant URL.
	DefaultBasePath = "/scim/v2"
	// DefaultMaxUserBodyBytes is the largest user request read. A user is a few hundred bytes; Entra's
	// with every attribute mapped is a few kilobytes.
	DefaultMaxUserBodyBytes = 64 << 10
	// DefaultMaxGroupBodyBytes is the largest group request read, which may name thousands of members.
	DefaultMaxGroupBodyBytes = 1 << 20
	// DefaultCount is how many resources a page holds where the query does not say.
	DefaultCount = 100
	// MaxCount is the most resources a page holds, whatever the query says.
	MaxCount = 200
)

// The actions a record is of.
const (
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionDelete = "delete"
)

// Record is a request that would change a resource, as the store answered it.
type Record struct {
	Action string
	// ResourceType is scim.ResourceTypeUser or scim.ResourceTypeGroup.
	ResourceType string
	// ResourceId is the resource's id; for a create, the id it was given, or "" where it was refused.
	ResourceId string
	Caller     *scim.Caller
	// Request is what was asked: the *resource.User or *resource.Group to create, the
	// *patch.UserChange or *patch.GroupChange to make, nil for a delete or a request that could not
	// be read.
	Request any
	// Err is why the request was refused, nil where it was not.
	Err error
}

// Recorder is told of every request that would change a resource.
type Recorder func(ctx context.Context, record *Record)

type Endpoint struct {
	// BasePath is the path the endpoint answers below.
	BasePath string
	// Origin is the service's public origin, which locations are written with: Location and
	// meta.location.
	Origin string
	// TokenPrefix is what every token starts with; see the token package.
	TokenPrefix string
	// RateLimitingConfiguration limits the requests of each client, every method together.
	RateLimitingConfiguration *muxTypesRateLimiting.RateLimitingConfiguration
	MaxUserBodyBytes          int64
	MaxGroupBodyBytes         int64

	verifier store.TokenVerifier
	users    store.UserStore
	groups   store.GroupStore
	record   Recorder

	endpoints   []*initialization_endpoint.Endpoint
	initialized bool
}

// New is the endpoint at the base path, DefaultBasePath where it is "".
func New(basePath string) *Endpoint {
	if basePath == "" {
		basePath = DefaultBasePath
	}

	return &Endpoint{
		BasePath:          strings.TrimSuffix(basePath, "/"),
		MaxUserBodyBytes:  DefaultMaxUserBodyBytes,
		MaxGroupBodyBytes: DefaultMaxGroupBodyBytes,
	}
}

// Initialize gives the endpoint what it serves. groups may be nil, for a service that keeps no
// groups: the endpoint then answers no group requests and names no Group resource type. record may be
// nil, for a service that keeps no record of changes.
func (e *Endpoint) Initialize(
	origin string,
	tokenPrefix string,
	verifier store.TokenVerifier,
	users store.UserStore,
	groups store.GroupStore,
	record Recorder,
) error {
	if origin == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("origin"))
	}
	if _, err := url.Parse(origin); err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("url parse (origin): %w", err), origin)
	}
	if tokenPrefix == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("token prefix"))
	}
	if utils.IsNil(verifier) {
		return altshiftErrors.NewWithTrace(nil_error.New("token verifier"))
	}
	if utils.IsNil(users) {
		return altshiftErrors.NewWithTrace(nil_error.New("user store"))
	}
	if !strings.HasPrefix(e.BasePath, "/") {
		return altshiftErrors.NewWithTrace(errRelativeBasePath, e.BasePath)
	}

	e.Origin = strings.TrimSuffix(origin, "/")
	e.TokenPrefix = tokenPrefix
	e.verifier = verifier
	e.users = users
	if !utils.IsNil(groups) {
		e.groups = groups
	}
	e.record = record

	authenticator := request_parser.New(e.authenticate)
	maxBodyBytes := max(e.MaxUserBodyBytes, e.MaxGroupBodyBytes)

	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	e.endpoints = make([]*initialization_endpoint.Endpoint, 0, len(methods))
	for _, method := range methods {
		// The content type is checked here, not by the mux, which takes one alone; SCIM's requests
		// come as either of two.
		bodyLoader := &body_loader.Loader{Setting: body_setting.Optional, MaxBytes: maxBodyBytes}
		if method == http.MethodGet || method == http.MethodDelete {
			bodyLoader = &body_loader.Loader{Setting: body_setting.Forbidden}
		}

		e.endpoints = append(e.endpoints, &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:                      e.BasePath,
				Method:                    method,
				Subtree:                   true,
				AuthenticationParser:      authenticator,
				BodyLoader:                bodyLoader,
				RateLimitingConfiguration: e.RateLimitingConfiguration,
				ProblemDetailConverter:    scim.ProblemDetailConverter,
				Handler:                   e.handle,
			},
			Initialized: true,
		})
	}

	e.initialized = true
	return nil
}

// Endpoints are the endpoints to add to the mux, one per method, once the endpoint is initialized.
func (e *Endpoint) Endpoints() []*initialization_endpoint.Endpoint {
	if !e.initialized {
		return []*initialization_endpoint.Endpoint{
			{Endpoint: &endpoint.Endpoint{Path: e.BasePath, Method: http.MethodGet, Subtree: true}},
		}
	}

	return e.endpoints
}

var (
	errRelativeBasePath     = errors.New("the base path does not start with a slash")
	errAuthorizationHeaders = errors.New("not one authorization header")
	errNotBearer            = errors.New("not a bearer token")
	errMalformedToken       = errors.New("a malformed token")
)

// unauthorized is the one refusal of every request whose token is not admitted, whatever the reason,
// which goes to the log alone.
func unauthorized(err error) *response_error.ResponseError {
	responseError := scim.ResponseError(scim.NewError(http.StatusUnauthorized, "", "The token is not valid."))
	responseError.ClientError = err
	responseError.Headers = append(responseError.Headers, &response.HeaderEntry{
		Name:  www_authenticate.HeaderName,
		Value: www_authenticate.Bearer(www_authenticate.ErrorInvalidToken, ""),
	})

	return responseError
}

// authenticate admits a request whose bearer token the verifier knows.
func (e *Endpoint) authenticate(request *http.Request) (any, *response_error.ResponseError) {
	values := request.Header.Values("Authorization")
	if len(values) != 1 {
		return nil, unauthorized(fmt.Errorf("%w: %d", errAuthorizationHeaders, len(values)))
	}

	scheme, tokenString, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, unauthorized(errNotBearer)
	}
	tokenString = strings.TrimSpace(tokenString)
	if !token.WellFormed(e.TokenPrefix, tokenString) {
		return nil, unauthorized(errMalformedToken)
	}

	caller, err := e.verifier.Verify(request.Context(), token.Hash(tokenString))
	if err != nil {
		if errors.Is(err, token.ErrRefused) {
			return nil, unauthorized(err)
		}
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("verify: %w", err))}
	}
	if caller == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("caller"))}
	}

	return caller, nil
}

// route is what a path below the base path names: a collection, and a resource of it.
type route struct {
	collection string
	id         string
}

const (
	collectionUsers                 = "Users"
	collectionGroups                = "Groups"
	collectionServiceProviderConfig = "ServiceProviderConfig"
	collectionResourceTypes         = "ResourceTypes"
	collectionSchemas               = "Schemas"
)

var collections = []string{
	collectionUsers,
	collectionGroups,
	collectionServiceProviderConfig,
	collectionResourceTypes,
	collectionSchemas,
}

// routeOf is what the path names, or nil where it names nothing here.
func (e *Endpoint) routeOf(path string) *route {
	rest, ok := strings.CutPrefix(path, e.BasePath)
	if !ok {
		return nil
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return nil
	}

	collection, id, _ := strings.Cut(rest, "/")
	if strings.Contains(id, "/") {
		return nil
	}

	for _, known := range collections {
		if strings.EqualFold(collection, known) {
			if known == collectionGroups && e.groups == nil {
				return nil
			}
			if known == collectionServiceProviderConfig && id != "" {
				return nil
			}
			return &route{collection: known, id: id}
		}
	}

	return nil
}

func notFound() *response_error.ResponseError {
	return scim.ResponseError(scim.NotFound("Nothing is here."))
}

func methodNotAllowed(allowed ...string) *response_error.ResponseError {
	responseError := scim.ResponseError(scim.NewError(
		http.StatusMethodNotAllowed,
		"",
		fmt.Sprintf("Expected %s.", strings.Join(allowed, ", ")),
	))
	responseError.Headers = append(responseError.Headers, &response.HeaderEntry{Name: "Allow", Value: strings.Join(allowed, ", ")})

	return responseError
}

func notImplemented() *response_error.ResponseError {
	return scim.ResponseError(scim.NewError(http.StatusNotImplemented, "", "PUT is not supported; use PATCH."))
}

func (e *Endpoint) handle(request *http.Request, body []byte) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()

	caller, responseError := muxUtils.GetServerNonZeroParsedRequestAuthentication[*scim.Caller](ctx)
	if responseError != nil {
		return nil, responseError
	}

	route := e.routeOf(request.URL.Path)
	if route == nil {
		return nil, notFound()
	}

	// A query that cannot be read is refused rather than read in part: URL.Query leaves out a pair
	// it cannot decode, and a filter left out would answer with every resource.
	if _, err := url.ParseQuery(request.URL.RawQuery); err != nil {
		return nil, scim.ResponseError(fmt.Errorf("%w: %w", scim.BadRequest("", "The query string is not valid."), err))
	}

	method := request.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}

	switch route.collection {
	case collectionUsers:
		return e.handleUsers(request, method, route.id, body, caller)
	case collectionGroups:
		return e.handleGroups(request, method, route.id, body, caller)
	}

	if method != http.MethodGet {
		return nil, methodNotAllowed(http.MethodGet)
	}

	return e.handleDiscovery(route)
}

func (e *Endpoint) handleUsers(
	request *http.Request,
	method string,
	id string,
	body []byte,
	caller *scim.Caller,
) (*response.Response, *response_error.ResponseError) {
	if id == "" {
		switch method {
		case http.MethodGet:
			return e.listUsers(request)
		case http.MethodPost:
			return e.createUser(request, body, caller)
		}
		return nil, methodNotAllowed(http.MethodGet, http.MethodPost)
	}

	switch method {
	case http.MethodGet:
		return e.readUser(request, id)
	case http.MethodPatch:
		return e.updateUser(request, id, body, caller)
	case http.MethodDelete:
		return e.deleteUser(request, id, caller)
	case http.MethodPut:
		return nil, notImplemented()
	}

	return nil, methodNotAllowed(http.MethodDelete, http.MethodGet, http.MethodPatch)
}

func (e *Endpoint) handleGroups(
	request *http.Request,
	method string,
	id string,
	body []byte,
	caller *scim.Caller,
) (*response.Response, *response_error.ResponseError) {
	if id == "" {
		switch method {
		case http.MethodGet:
			return e.listGroups(request)
		case http.MethodPost:
			return e.createGroup(request, body, caller)
		}
		return nil, methodNotAllowed(http.MethodGet, http.MethodPost)
	}

	switch method {
	case http.MethodGet:
		return e.readGroup(request, id)
	case http.MethodPatch:
		return e.updateGroup(request, id, body, caller)
	case http.MethodDelete:
		return e.deleteGroup(request, id, caller)
	case http.MethodPut:
		return nil, notImplemented()
	}

	return nil, methodNotAllowed(http.MethodDelete, http.MethodGet, http.MethodPatch)
}

// readBody is the request's body, refusing one that is missing, of another type, or too large for
// what it is.
func readBody(request *http.Request, body []byte, maxBytes int64) error {
	contentType := request.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || (mediaType != scim.ContentType && mediaType != "application/json") {
		return scim.NewError(
			http.StatusUnsupportedMediaType,
			"",
			fmt.Sprintf("Expected the Content-Type %s, observed %q.", scim.ContentType, contentType),
		)
	}

	if len(body) == 0 {
		return scim.BadRequest(scim.ScimTypeInvalidSyntax, "A body is expected.")
	}
	if maxBytes > 0 && int64(len(body)) > maxBytes {
		return scim.NewError(http.StatusRequestEntityTooLarge, "", fmt.Sprintf("The body is larger than %d bytes.", maxBytes))
	}

	return nil
}

// location is the URL of the collection's resource.
func (e *Endpoint) location(collection string, id string) string {
	return e.Origin + e.BasePath + "/" + collection + "/" + url.PathEscape(id)
}

// withMeta fills in a resource's meta: its type and location.
func withMeta(meta *resource.Meta, resourceType string, location string) *resource.Meta {
	filled := &resource.Meta{ResourceType: resourceType, Location: location}
	if meta != nil {
		filled.Created = meta.Created
		filled.LastModified = meta.LastModified
	}

	return filled
}

func (e *Endpoint) completeUser(user *resource.User) *resource.User {
	completed := *user
	completed.Schemas = []string{scim.SchemaUser}
	completed.Meta = withMeta(user.Meta, scim.ResourceTypeUser, e.location(collectionUsers, user.Id))
	if completed.Active == nil {
		active := true
		completed.Active = &active
	}

	return &completed
}

func (e *Endpoint) completeGroup(group *resource.Group) *resource.Group {
	completed := *group
	completed.Schemas = []string{scim.SchemaGroup}
	completed.Meta = withMeta(group.Meta, scim.ResourceTypeGroup, e.location(collectionGroups, group.Id))
	if completed.Members != nil {
		completed.Members = make([]*resource.Member, 0, len(group.Members))
		for _, member := range group.Members {
			if member == nil {
				continue
			}
			completedMember := *member
			completedMember.Ref = e.location(collectionUsers, member.Value)
			if completedMember.Type == "" {
				completedMember.Type = scim.ResourceTypeUser
			}
			completed.Members = append(completed.Members, &completedMember)
		}
	}

	return &completed
}

// respond answers with the value as SCIM's media type, and never kept by anything in between: what
// a SCIM response carries is personal data.
func respond(status int, value any, extraHeaders ...*response.HeaderEntry) (*response.Response, *response_error.ResponseError) {
	headers := append(
		slices.Clone(extraHeaders),
		&response.HeaderEntry{Name: "Cache-Control", Value: "no-store", Overwrite: true},
	)
	if value == nil {
		return &response.Response{StatusCode: status, Headers: headers}, nil
	}

	data, err := json.Marshal(value)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json marshal: %w", err)),
		}
	}

	headers = append(headers, &response.HeaderEntry{Name: "Content-Type", Value: scim.ContentType})
	return &response.Response{StatusCode: status, Headers: headers, Body: data}, nil
}

func (e *Endpoint) recordRequest(ctx context.Context, record *Record) {
	if e.record != nil {
		e.record(ctx, record)
	}
}

// paging is a query's startIndex and count, as RFC 7644 Section 3.4.2.4 reads them: a startIndex
// below 1 is 1, and a negative count is 0.
func paging(query url.Values) (int, int, error) {
	startIndex := 1
	if value := query.Get("startIndex"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return 0, 0, scim.BadRequest(scim.ScimTypeInvalidValue, "startIndex is an integer.")
		}
		startIndex = max(parsed, 1)
	}

	count := DefaultCount
	if value := query.Get("count"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return 0, 0, scim.BadRequest(scim.ScimTypeInvalidValue, "count is an integer.")
		}
		count = min(max(parsed, 0), MaxCount)
	}

	return startIndex, count, nil
}

// userFilterPaths and groupFilterPaths are what a filter may name; see filter.Parse.
var (
	userFilterPaths = map[string]*filter.Attribute{
		"username":                     {Name: "userName", Type: filter.TypeString},
		"externalid":                   {Name: "externalId", Type: filter.TypeString},
		"id":                           {Name: "id", Type: filter.TypeString},
		"displayname":                  {Name: "displayName", Type: filter.TypeString},
		"active":                       {Name: "active", Type: filter.TypeBoolean},
		"emails.value":                 {Name: FilterEmail, Type: filter.TypeString},
		`emails[type eq "work"].value`: {Name: FilterEmail, Type: filter.TypeString},
	}
	groupFilterPaths = map[string]*filter.Attribute{
		"displayname": {Name: "displayName", Type: filter.TypeString},
		"externalid":  {Name: "externalId", Type: filter.TypeString},
		"id":          {Name: "id", Type: filter.TypeString},
	}
)

// The attribute names a filter's condition carries, which a store filters by.
const (
	FilterUserName    = "userName"
	FilterExternalId  = "externalId"
	FilterId          = "id"
	FilterDisplayName = "displayName"
	FilterActive      = "active"
	// FilterEmail is the work address: emails.value, or emails[type eq "work"].value, which are the
	// same address where only the work one is kept.
	FilterEmail = "emails.value"
)

// listQuery is the store query a list request asks for, and the projection of what it answers.
func listQuery(request *http.Request, schemaUrn string, paths map[string]*filter.Attribute) (*store.Query, *projection.Projection, error) {
	values := request.URL.Query()

	var conditions []*filter.Condition
	if filterString := values.Get("filter"); filterString != "" {
		var err error
		conditions, err = filter.Parse(filterString, schemaUrn, paths)
		if err != nil {
			return nil, nil, err
		}
	}

	startIndex, count, err := paging(values)
	if err != nil {
		return nil, nil, err
	}

	resourceProjection := projection.Parse(values, schemaUrn)

	return &store.Query{
		Conditions:  conditions,
		StartIndex:  startIndex,
		Count:       count,
		WithMembers: resourceProjection.Includes("members"),
	}, resourceProjection, nil
}

func listResponse(totalResults int, startIndex int, resources []jsontext.Value) *resource.ListResponse {
	if resources == nil {
		resources = []jsontext.Value{}
	}

	return &resource.ListResponse{
		Schemas:      []string{scim.MessageListResponse},
		TotalResults: totalResults,
		StartIndex:   startIndex,
		ItemsPerPage: len(resources),
		Resources:    resources,
	}
}

// list answers a list request with a page of the store's resources, each completed and projected
// by render.
func list[T comparable](
	request *http.Request,
	schemaUrn string,
	paths map[string]*filter.Attribute,
	listPage func(context.Context, *store.Query) (*store.Page[T], error),
	render func(T, *projection.Projection) any,
) (*response.Response, *response_error.ResponseError) {
	query, resourceProjection, err := listQuery(request, schemaUrn, paths)
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	page, err := listPage(request.Context(), query)
	if err != nil {
		return nil, scim.ResponseError(altshiftErrors.New(fmt.Errorf("list: %w", err)))
	}
	if page == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("page"))}
	}

	var resources []jsontext.Value
	if query.Count > 0 {
		var zero T
		for _, resource := range page.Resources {
			if resource == zero {
				continue
			}
			data, err := json.Marshal(render(resource, resourceProjection))
			if err != nil {
				return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (resource): %w", err))}
			}
			resources = append(resources, data)
		}
	}

	return respond(http.StatusOK, listResponse(page.TotalResults, query.StartIndex, resources))
}

func (e *Endpoint) listUsers(request *http.Request) (*response.Response, *response_error.ResponseError) {
	return list(request, scim.SchemaUser, userFilterPaths, e.users.ListUsers, func(user *resource.User, userProjection *projection.Projection) any {
		return e.completeUser(user).Project(userProjection)
	})
}

func (e *Endpoint) listGroups(request *http.Request) (*response.Response, *response_error.ResponseError) {
	return list(request, scim.SchemaGroup, groupFilterPaths, e.groups.ListGroups, func(group *resource.Group, groupProjection *projection.Projection) any {
		return e.completeGroup(group).Project(groupProjection)
	})
}

func (e *Endpoint) readUser(request *http.Request, id string) (*response.Response, *response_error.ResponseError) {
	user, err := e.users.ReadUser(request.Context(), id)
	if err != nil {
		return nil, scim.ResponseError(altshiftErrors.New(fmt.Errorf("read user: %w", err), id))
	}
	if user == nil {
		return nil, notFound()
	}

	return respond(http.StatusOK, e.completeUser(user).Project(projection.Parse(request.URL.Query(), scim.SchemaUser)))
}

func (e *Endpoint) readGroup(request *http.Request, id string) (*response.Response, *response_error.ResponseError) {
	groupProjection := projection.Parse(request.URL.Query(), scim.SchemaGroup)
	group, err := e.groups.ReadGroup(request.Context(), id, groupProjection.Includes("members"))
	if err != nil {
		return nil, scim.ResponseError(altshiftErrors.New(fmt.Errorf("read group: %w", err), id))
	}
	if group == nil {
		return nil, notFound()
	}

	return respond(http.StatusOK, e.completeGroup(group).Project(groupProjection))
}

func (e *Endpoint) createUser(request *http.Request, body []byte, caller *scim.Caller) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()
	record := &Record{Action: ActionCreate, ResourceType: scim.ResourceTypeUser, Caller: caller}

	user, err := func() (*resource.User, error) {
		if err := readBody(request, body, e.MaxUserBodyBytes); err != nil {
			return nil, err
		}

		var requested resource.User
		if err := resource.Unmarshal(body, &requested); err != nil {
			return nil, err
		}
		record.Request = &requested

		if strings.TrimSpace(requested.UserName) == "" {
			return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "userName is required.")
		}
		requested.Id = ""
		requested.Meta = nil

		created, err := e.users.CreateUser(ctx, caller, &requested)
		if err != nil {
			return nil, fmt.Errorf("create user: %w", err)
		}
		if created == nil || created.Id == "" {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("created user"))
		}

		return created, nil
	}()
	if user != nil {
		record.ResourceId = user.Id
	}
	record.Err = err
	e.recordRequest(ctx, record)
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	completed := e.completeUser(user)
	return respond(
		http.StatusCreated,
		completed.Project(projection.Parse(request.URL.Query(), scim.SchemaUser)),
		&response.HeaderEntry{Name: "Location", Value: completed.Meta.Location},
	)
}

func (e *Endpoint) createGroup(request *http.Request, body []byte, caller *scim.Caller) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()
	record := &Record{Action: ActionCreate, ResourceType: scim.ResourceTypeGroup, Caller: caller}

	group, err := func() (*resource.Group, error) {
		if err := readBody(request, body, e.MaxGroupBodyBytes); err != nil {
			return nil, err
		}

		var requested resource.Group
		if err := resource.Unmarshal(body, &requested); err != nil {
			return nil, err
		}
		record.Request = &requested

		if strings.TrimSpace(requested.DisplayName) == "" {
			return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "displayName is required.")
		}
		for _, member := range requested.Members {
			if member == nil || member.Value == "" {
				return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "A member is named by its value, the user's id.")
			}
		}
		requested.Id = ""
		requested.Meta = nil

		created, err := e.groups.CreateGroup(ctx, caller, &requested)
		if err != nil {
			return nil, fmt.Errorf("create group: %w", err)
		}
		if created == nil || created.Id == "" {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("created group"))
		}

		return created, nil
	}()
	if group != nil {
		record.ResourceId = group.Id
	}
	record.Err = err
	e.recordRequest(ctx, record)
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	completed := e.completeGroup(group)
	return respond(
		http.StatusCreated,
		completed.Project(projection.Parse(request.URL.Query(), scim.SchemaGroup)),
		&response.HeaderEntry{Name: "Location", Value: completed.Meta.Location},
	)
}

// patchRequest is the PATCH request in the body.
func patchRequest(request *http.Request, body []byte, maxBytes int64) (*resource.PatchRequest, error) {
	if err := readBody(request, body, maxBytes); err != nil {
		return nil, err
	}

	var patchRequest resource.PatchRequest
	if err := resource.Unmarshal(body, &patchRequest); err != nil {
		return nil, err
	}

	if len(patchRequest.Schemas) > 0 && !slices.Contains(patchRequest.Schemas, scim.MessagePatchOp) {
		return nil, scim.BadRequest(scim.ScimTypeInvalidSyntax, fmt.Sprintf("A PATCH request's schemas include %s.", scim.MessagePatchOp))
	}

	return &patchRequest, nil
}

func (e *Endpoint) updateUser(request *http.Request, id string, body []byte, caller *scim.Caller) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()
	record := &Record{Action: ActionUpdate, ResourceType: scim.ResourceTypeUser, ResourceId: id, Caller: caller}

	user, err := func() (*resource.User, error) {
		requested, err := patchRequest(request, body, e.MaxUserBodyBytes)
		if err != nil {
			return nil, err
		}

		change, err := patch.User(requested)
		if err != nil {
			return nil, err
		}
		record.Request = change

		updated, err := e.users.UpdateUser(ctx, caller, id, change)
		if err != nil {
			return nil, fmt.Errorf("update user: %w", err)
		}
		if updated == nil {
			return nil, altshiftErrors.NewWithTrace(nil_error.New("updated user"))
		}

		return updated, nil
	}()
	record.Err = err
	e.recordRequest(ctx, record)
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	return respond(http.StatusOK, e.completeUser(user).Project(projection.Parse(request.URL.Query(), scim.SchemaUser)))
}

// updateGroup answers 204 without the group, as Entra ID expects: a group of thousands of members
// would otherwise be read and written out for every member added.
func (e *Endpoint) updateGroup(request *http.Request, id string, body []byte, caller *scim.Caller) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()
	record := &Record{Action: ActionUpdate, ResourceType: scim.ResourceTypeGroup, ResourceId: id, Caller: caller}

	err := func() error {
		requested, err := patchRequest(request, body, e.MaxGroupBodyBytes)
		if err != nil {
			return err
		}

		change, err := patch.Group(requested)
		if err != nil {
			return err
		}
		record.Request = change

		if err := e.groups.UpdateGroup(ctx, caller, id, change); err != nil {
			return fmt.Errorf("update group: %w", err)
		}

		return nil
	}()
	record.Err = err
	e.recordRequest(ctx, record)
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	return respond(http.StatusNoContent, nil)
}

func (e *Endpoint) deleteUser(request *http.Request, id string, caller *scim.Caller) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()

	err := e.users.DeleteUser(ctx, caller, id)
	if err != nil {
		err = fmt.Errorf("delete user: %w", err)
	}
	e.recordRequest(ctx, &Record{Action: ActionDelete, ResourceType: scim.ResourceTypeUser, ResourceId: id, Caller: caller, Err: err})
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	return respond(http.StatusNoContent, nil)
}

func (e *Endpoint) deleteGroup(request *http.Request, id string, caller *scim.Caller) (*response.Response, *response_error.ResponseError) {
	ctx := request.Context()

	err := e.groups.DeleteGroup(ctx, caller, id)
	if err != nil {
		err = fmt.Errorf("delete group: %w", err)
	}
	e.recordRequest(ctx, &Record{Action: ActionDelete, ResourceType: scim.ResourceTypeGroup, ResourceId: id, Caller: caller, Err: err})
	if err != nil {
		return nil, scim.ResponseError(err)
	}

	return respond(http.StatusNoContent, nil)
}

// handleDiscovery answers for the documents of RFC 7644 Section 4.
func (e *Endpoint) handleDiscovery(route *route) (*response.Response, *response_error.ResponseError) {
	base := e.Origin + e.BasePath

	switch route.collection {
	case collectionServiceProviderConfig:
		config := discovery.NewServiceProviderConfig(MaxCount)
		config.Meta.Location = base + "/" + collectionServiceProviderConfig
		return respond(http.StatusOK, config)
	case collectionResourceTypes:
		resourceTypes := []*discovery.ResourceType{discovery.UserResourceType()}
		if e.groups != nil {
			resourceTypes = append(resourceTypes, discovery.GroupResourceType())
		}
		for _, resourceType := range resourceTypes {
			resourceType.Meta.Location = base + "/" + collectionResourceTypes + "/" + resourceType.Id
		}
		return discoveryResponse(route.id, resourceTypes, func(resourceType *discovery.ResourceType) string { return resourceType.Id })
	case collectionSchemas:
		schemas := []*discovery.Schema{discovery.UserSchema()}
		if e.groups != nil {
			schemas = append(schemas, discovery.GroupSchema())
		}
		for _, schema := range schemas {
			schema.Meta.Location = base + "/" + collectionSchemas + "/" + schema.Id
		}
		return discoveryResponse(route.id, schemas, func(schema *discovery.Schema) string { return schema.Id })
	}

	return nil, notFound()
}

// discoveryResponse is the document of the id, or all of them in a list where id is "".
func discoveryResponse[T any](id string, documents []T, idOf func(T) string) (*response.Response, *response_error.ResponseError) {
	if id != "" {
		for _, document := range documents {
			if idOf(document) == id {
				return respond(http.StatusOK, document)
			}
		}
		return nil, notFound()
	}

	resources := make([]jsontext.Value, 0, len(documents))
	for _, document := range documents {
		data, err := json.Marshal(document)
		if err != nil {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (discovery): %w", err))}
		}
		resources = append(resources, data)
	}

	return respond(http.StatusOK, listResponse(len(resources), 1, resources))
}

// maskedPaths are the paths the endpoint answers at: the base path, which "/*" does not match, and
// every path below it.
func (e *Endpoint) maskedPaths() []string {
	return []string{e.BasePath, e.BasePath + "/*"}
}

// MaskedUrlParams is the filter, which names the users looked up by their names and addresses.
func (e *Endpoint) MaskedUrlParams() []*schema.Url {
	urls := make([]*schema.Url, 0, 2)
	for _, path := range e.maskedPaths() {
		urls = append(urls, &schema.Url{Path: path, Query: "filter"})
	}
	return urls
}

// MaskedBodyFields is every body, both ways, whole: each is a person's name and address, or the
// members of a group.
func (e *Endpoint) MaskedBodyFields() (*log_masking.BodyFields, error) {
	masked := make([]*http_context_extractor_config.MaskedBodyFields, 0, 2)
	for _, path := range e.maskedPaths() {
		masked = append(masked, &http_context_extractor_config.MaskedBodyFields{Url: &schema.Url{Path: path}})
	}

	return &log_masking.BodyFields{Request: masked, Response: masked}, nil
}

// MaskedHeaders is the token, whole.
func (e *Endpoint) MaskedHeaders() []*http_context_extractor_config.MaskedHeader {
	headers := make([]*http_context_extractor_config.MaskedHeader, 0, 2)
	for _, path := range e.maskedPaths() {
		headers = append(headers, &http_context_extractor_config.MaskedHeader{Url: &schema.Url{Path: path}, Headers: []string{"Authorization"}})
	}
	return headers
}

// Ensure the endpoint says what the log masks.
var _ log_masking.Masker = (*Endpoint)(nil)
