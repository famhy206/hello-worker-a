package gitlab_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	lablog "gitlab.com/gitlab-org/labkit/v2/log"

	"gitlab.com/gitlab-org/gitlab-shell/v14/client"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/clients/gitlab"
)

const (
	testSecret       = "test-secret-value"
	testLocalhost    = "http://localhost"
	testCheckAPIPath = "/api/v4/internal/check"
)

func newTestClient(t *testing.T, srv *httptest.Server) *gitlab.Client {
	t.Helper()
	c, err := gitlab.New(&gitlab.Config{
		GitlabURL:          srv.URL,
		Secret:             testSecret,
		ReadTimeoutSeconds: 10,
	})
	require.NoError(t, err)
	return c
}

func TestNew_NilConfig(t *testing.T) {
	_, err := gitlab.New(nil)
	require.ErrorContains(t, err, "config must not be nil")
}

func TestNew_EmptySecret(t *testing.T) {
	_, err := gitlab.New(&gitlab.Config{GitlabURL: testLocalhost, Secret: ""})
	require.ErrorContains(t, err, "secret must not be empty")
}

func TestNew_WhitespaceOnlySecret(t *testing.T) {
	_, err := gitlab.New(&gitlab.Config{GitlabURL: testLocalhost, Secret: "   \n"})
	require.ErrorContains(t, err, "secret must not be empty")
}

func TestNew_UnknownURLPrefix(t *testing.T) {
	_, err := gitlab.New(&gitlab.Config{GitlabURL: "ftp://example.com", Secret: testSecret})
	require.ErrorContains(t, err, "unknown GitLab URL prefix")
}

func TestGet_SetsRequiredHeaders(t *testing.T) {
	var capturedReq *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedReq = r
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)

	resp, err := c.Get(context.Background(), "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, capturedReq, "expected the test handler to have been called")
	require.Equal(t, "application/json", capturedReq.Header.Get("Content-Type"))
	require.Equal(t, "GitLab-Shell", capturedReq.Header.Get("User-Agent"))
	require.Equal(t, testCheckAPIPath, capturedReq.URL.Path)

	// JWT header must be present and valid
	tokenStr := capturedReq.Header.Get("Gitlab-Shell-Api-Request")
	require.NotEmpty(t, tokenStr)

	token, err := jwt.ParseWithClaims(tokenStr, &jwt.RegisteredClaims{}, func(_ *jwt.Token) (any, error) {
		return []byte(testSecret), nil
	})
	require.NoError(t, err)
	require.True(t, token.Valid)

	claims, ok := token.Claims.(*jwt.RegisteredClaims)
	require.True(t, ok)
	require.Equal(t, "gitlab-shell", claims.Issuer)
	require.WithinDuration(t, time.Now(), claims.IssuedAt.Time, 5*time.Second)
}

func TestPost_SendsJSONBody(t *testing.T) {
	var received map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)

	resp, err := c.Post(context.Background(), "/lfs/objects", map[string]string{"key": "value"})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, map[string]string{"key": "value"}, received)
}

func TestGet_NormalizesPath(t *testing.T) {
	paths := []struct {
		input    string
		wantPath string
	}{
		{"/check", testCheckAPIPath},
		{"check", testCheckAPIPath},
		{testCheckAPIPath, testCheckAPIPath},
		// Traversal segments within the prefix are collapsed safely.
		{"/check/../other", "/api/v4/internal/other"},
	}

	for _, tc := range paths {
		t.Run(tc.input, func(t *testing.T) {
			var gotPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			c := newTestClient(t, srv)
			resp, err := c.Get(context.Background(), tc.input)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, tc.wantPath, gotPath)
		})
	}
}

func TestGet_PathTraversalRejected(t *testing.T) {
	// Paths that escape /api/v4/internal after cleaning must be rejected
	// rather than silently rewritten.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	resp, err := c.Get(context.Background(), "/../../../etc/passwd")
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)
	require.ErrorContains(t, err, "escapes the internal API prefix")
}

func TestNew_BasicAuth(t *testing.T) {
	var gotUser, gotPass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, _ = r.BasicAuth()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, err := gitlab.New(&gitlab.Config{
		GitlabURL: srv.URL,
		User:      "alice",
		Password:  "hunter2",
		Secret:    testSecret,
	})
	require.NoError(t, err)

	resp, err := c.Get(context.Background(), "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, "alice", gotUser)
	require.Equal(t, "hunter2", gotPass)
}

func TestNew_BasicAuthEmptyPassword(t *testing.T) {
	// Basic auth requires both a username and a password, matching the old
	// client.GitlabNetClient behavior. A username alone is not sufficient.
	var gotAuthHeader bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _, gotAuthHeader = r.BasicAuth()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, err := gitlab.New(&gitlab.Config{
		GitlabURL: srv.URL,
		User:      "alice",
		Password:  "",
		Secret:    testSecret,
	})
	require.NoError(t, err)

	resp, err := c.Get(context.Background(), "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.False(t, gotAuthHeader)
}

func TestNew_UnixSocket(t *testing.T) {
	// Ensure a unix:// URL is accepted and produces the correct base host.
	// We don't spin up a real socket; just verify New() doesn't error.
	_, err := gitlab.New(&gitlab.Config{
		GitlabURL: "http+unix:///tmp/gitlab.sock",
		Secret:    testSecret,
	})
	require.NoError(t, err)
}

func TestPost_WithSecretWhitespace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Secrets with surrounding whitespace should be trimmed before signing.
	c, err := gitlab.New(&gitlab.Config{
		GitlabURL: srv.URL,
		Secret:    "  " + testSecret + "\n",
	})
	require.NoError(t, err)

	resp, err := c.Post(context.Background(), "/check", nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestNew_HTTPS_MissingCaFile(t *testing.T) {
	_, err := gitlab.New(&gitlab.Config{
		GitlabURL: "https://localhost",
		Secret:    testSecret,
		CaFile:    "/nonexistent/ca.pem",
	})
	require.Error(t, err)
	require.ErrorContains(t, err, "reading CA file")
}

func TestGet_PathAlreadyPrefixed(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	resp, err := c.Get(context.Background(), testCheckAPIPath)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Path must not be double-prefixed.
	require.False(t, strings.HasPrefix(gotPath, "/api/v4/internal/api/v4/internal"),
		"path was double-prefixed: %s", gotPath)
	require.Equal(t, testCheckAPIPath, gotPath)
}

func TestGet_ForwardsRemoteIP(t *testing.T) {
	var gotForwardedFor string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotForwardedFor = r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)

	ctx := context.WithValue(context.Background(), client.OriginalRemoteIPContextKey{}, "1.2.3.4")
	resp, err := c.Get(ctx, "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, "1.2.3.4", gotForwardedFor)
}

// TestGet_RetryPolicy pins the retry behavior to match the legacy
// client.GitlabNetClient (hashicorp/go-retryablehttp with RetryMax=2):
// 3 total attempts on transient 5xx and 429, single attempt on
// terminal statuses including 501 (Not Implemented) and any 2xx/4xx.
func TestGet_RetryPolicy(t *testing.T) {
	cases := []struct {
		name         string
		serverStatus int
		wantAttempts int
	}{
		{"429_retried", http.StatusTooManyRequests, 3},
		{"500_retried", http.StatusInternalServerError, 3},
		{"502_retried", http.StatusBadGateway, 3},
		{"503_retried", http.StatusServiceUnavailable, 3},
		{"504_retried", http.StatusGatewayTimeout, 3},
		{"501_not_retried", http.StatusNotImplemented, 1},
		{"200_not_retried", http.StatusOK, 1},
		{"403_not_retried", http.StatusForbidden, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts++
				w.WriteHeader(tc.serverStatus)
			}))
			defer srv.Close()

			c, err := gitlab.New(&gitlab.Config{
				GitlabURL:          srv.URL,
				Secret:             testSecret,
				ReadTimeoutSeconds: 10,
			})
			require.NoError(t, err)

			resp, err := c.Get(context.Background(), "/check")
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, tc.serverStatus, resp.StatusCode)
			require.Equal(t, tc.wantAttempts, attempts)
		})
	}
}

// TestGet_RetryRecoversFromTransient5xx asserts that a transient failure
// followed by success returns the success response — proving the retry
// loop actually completes rather than just incrementing a counter.
func TestGet_RetryRecoversFromTransient5xx(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)
	resp, err := c.Get(context.Background(), "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, 3, attempts)
}

func TestGet_NoForwardedIPWithoutContext(t *testing.T) {
	var gotForwardedFor string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotForwardedFor = r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newTestClient(t, srv)

	resp, err := c.Get(context.Background(), "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Empty(t, gotForwardedFor)
}

func TestGet_NetworkErrorReturnsAPIError(t *testing.T) {
	// Close the server before making the request to force a connection-refused error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	url := srv.URL
	srv.Close()

	c, err := gitlab.New(&gitlab.Config{
		GitlabURL: url,
		Secret:    testSecret,
	})
	require.NoError(t, err)

	resp, err := c.Get(context.Background(), "/check")
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)

	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.Equal(t, "Internal API unreachable", apiErr.Msg)
	require.Equal(t, 0, apiErr.StatusCode)
	require.True(t, apiErr.System)
}

func TestGet_CanceledContextIsClientError(t *testing.T) {
	// A canceled context means the caller (e.g. the SSH client) went away
	// mid-request. That is a client-side outcome and must not be classified as a
	// System error, otherwise it would count toward the server-side error SLIs.
	// The context is canceled before Get is called, so the request must fail
	// before it ever reaches the server.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Errorf("server should not be reached when context is already canceled")
	}))
	defer srv.Close()

	c, err := gitlab.New(&gitlab.Config{
		GitlabURL: srv.URL,
		Secret:    testSecret,
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	resp, err := c.Get(ctx, "/check")
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)

	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.Equal(t, "Internal API unreachable", apiErr.Msg)
	require.False(t, apiErr.System, "a canceled context is client-side and must not count as a System error")
}

func TestWithHost(t *testing.T) {
	originalServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"source":"original"}`))
	}))
	defer originalServer.Close()

	newHostServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"source":"new-host"}`))
	}))
	defer newHostServer.Close()

	c := newTestClient(t, originalServer)

	t.Run("clone sends requests to new host", func(t *testing.T) {
		clone := c.WithHost(newHostServer.URL)

		resp, err := clone.Get(context.Background(), "/check")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		var dst struct {
			Source string `json:"source"`
		}
		require.NoError(t, gitlab.ParseJSON(resp, &dst))
		require.Equal(t, "new-host", dst.Source)
	})

	t.Run("original client is unaffected", func(t *testing.T) {
		_ = c.WithHost(newHostServer.URL)

		resp, err := c.Get(context.Background(), "/check")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		var dst struct {
			Source string `json:"source"`
		}
		require.NoError(t, gitlab.ParseJSON(resp, &dst))
		require.Equal(t, "original", dst.Source)
	})
}

func TestParseJSON_SuccessDecodes(t *testing.T) {
	body := bytes.NewBufferString(`{"key":"value"}`)
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(body),
	}

	var dst struct {
		Key string `json:"key"`
	}
	err := gitlab.ParseJSON(resp, &dst)
	require.NoError(t, err)
	require.Equal(t, "value", dst.Key)
}

func TestParseJSON_BadJSONReturnsParsingFailed(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewBufferString("not json")),
	}
	err := gitlab.ParseJSON(resp, &struct{}{})
	require.EqualError(t, err, "parsing failed")
}

func TestParseJSON_4xxWithMessageReturnsAPIError(t *testing.T) {
	body := bytes.NewBufferString(`{"message":"Not allowed!"}`)
	resp := &http.Response{
		StatusCode: http.StatusForbidden,
		Body:       io.NopCloser(body),
	}
	err := gitlab.ParseJSON(resp, &struct{}{})

	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.Equal(t, "Not allowed!", apiErr.Msg)
	require.Equal(t, http.StatusForbidden, apiErr.StatusCode)
	require.False(t, apiErr.System)
}

func TestParseJSON_5xxWithoutMessageReturnsAPIError(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusInternalServerError,
		Body:       io.NopCloser(bytes.NewBufferString("")),
	}
	err := gitlab.ParseJSON(resp, &struct{}{})

	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.Equal(t, "Internal API error (500)", apiErr.Msg)
	require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	require.True(t, apiErr.System)
}

func TestParseJSON_ErrorClassification(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		wantMsg    string
		wantSystem bool
	}{
		{
			name:       "400 bad request is a system error",
			status:     http.StatusBadRequest,
			body:       `{"message":"bad request"}`,
			wantMsg:    "bad request",
			wantSystem: true,
		},
		{
			name:       "403 forbidden is a policy error",
			status:     http.StatusForbidden,
			body:       `{"message":"denied"}`,
			wantMsg:    "denied",
			wantSystem: false,
		},
		{
			name:       "404 without message is a policy error",
			status:     http.StatusNotFound,
			body:       `{"error":"not found"}`,
			wantMsg:    "Internal API error (404)",
			wantSystem: false,
		},
		{
			name:       "502 bad gateway is a system error",
			status:     http.StatusBadGateway,
			body:       "<html>bad gateway</html>",
			wantMsg:    "Internal API error (502)",
			wantSystem: true,
		},
		{
			// Client.do turns redirects into errors before ParseJSON runs; this
			// case covers ParseJSON on its own.
			name:       "302 redirect is a system error",
			status:     http.StatusFound,
			body:       "",
			wantMsg:    `Internal API returned redirect (302) to ""`,
			wantSystem: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tc.status,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}

			err := gitlab.ParseJSON(resp, &struct{}{})

			var apiErr *client.APIError
			require.ErrorAs(t, err, &apiErr)
			require.NotNil(t, apiErr)
			require.Equal(t, tc.wantMsg, apiErr.Msg)
			require.Equal(t, tc.status, apiErr.StatusCode)
			require.Equal(t, tc.wantSystem, apiErr.System)
		})
	}
}

func TestParseJSON_TooManyRequests(t *testing.T) {
	const fallback = "This endpoint has been requested too many times. Try again later."

	cases := []struct {
		name    string
		body    string
		wantMsg string
	}{
		{
			name:    "nested message.error",
			body:    `{"message":{"error":"Retry later"}}`,
			wantMsg: "Retry later",
		},
		{
			name:    "string message",
			body:    `{"message":"Too many requests"}`,
			wantMsg: "Too many requests",
		},
		{
			name:    "empty body falls back to default message",
			body:    "",
			wantMsg: fallback,
		},
		{
			name:    "empty message.error falls back to default message",
			body:    `{"message":{"error":""}}`,
			wantMsg: fallback,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}

			err := gitlab.ParseJSON(resp, &struct{}{})

			var apiErr *client.APIError
			require.ErrorAs(t, err, &apiErr)
			require.NotNil(t, apiErr)
			require.Equal(t, tc.wantMsg, apiErr.Msg)
			require.Equal(t, http.StatusTooManyRequests, apiErr.StatusCode)
			require.False(t, apiErr.System)
		})
	}
}

// newRedirectTarget returns a server that records every request it receives.
func newRedirectTarget(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("redirect target received request: header=%q", r.Header.Get("Gitlab-Shell-Api-Request"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// newRedirectingServer returns a server that answers every request with a
// redirect to target, and a counter of the requests it received.
func newRedirectingServer(t *testing.T, status int, target string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, target, status)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

var redirectStatuses = []int{
	http.StatusMovedPermanently,
	http.StatusFound,
	http.StatusSeeOther,
	http.StatusTemporaryRedirect,
	http.StatusPermanentRedirect,
}

func requireRedirectError(t *testing.T, resp *http.Response, err error, status int) {
	t.Helper()
	require.Nil(t, resp)
	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.True(t, apiErr.System)
	require.Equal(t, status, apiErr.StatusCode)
	require.Contains(t, err.Error(), "Internal API returned redirect")
}

func TestPost_RefusesRedirects(t *testing.T) {
	for _, status := range redirectStatuses {
		t.Run(http.StatusText(status), func(t *testing.T) {
			target, hits := newRedirectTarget(t)
			srv, originHits := newRedirectingServer(t, status, target.URL+"/api/v4/internal/check")

			resp, err := newTestClient(t, srv).Post(context.Background(), "/check", map[string]string{"k": "v"}) //nolint:bodyclose // no response on error

			requireRedirectError(t, resp, err, status)
			require.Contains(t, err.Error(), target.URL)
			require.Zero(t, hits.Load())
			require.Equal(t, int32(1), originHits.Load(), "a redirect must not be retried")
		})
	}
}

func TestGet_RefusesRedirects(t *testing.T) {
	for _, status := range redirectStatuses {
		t.Run(http.StatusText(status), func(t *testing.T) {
			target, hits := newRedirectTarget(t)
			srv, originHits := newRedirectingServer(t, status, target.URL+"/api/v4/internal/check")

			resp, err := newTestClient(t, srv).Get(context.Background(), "/check") //nolint:bodyclose // no response on error

			requireRedirectError(t, resp, err, status)
			require.Zero(t, hits.Load())
			require.Equal(t, int32(1), originHits.Load(), "a redirect must not be retried")
		})
	}
}

func TestWithHost_RefusesRedirects(t *testing.T) {
	target, hits := newRedirectTarget(t)
	srv, _ := newRedirectingServer(t, http.StatusTemporaryRedirect, target.URL)

	baseSrv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(baseSrv.Close)
	resp, err := newTestClient(t, baseSrv).WithHost(srv.URL).Post(context.Background(), "/check", map[string]string{"k": "v"}) //nolint:bodyclose // no response on error

	requireRedirectError(t, resp, err, http.StatusTemporaryRedirect)
	require.Zero(t, hits.Load())
}

func TestGet_MultipleChoicesIsNotARedirectError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusMultipleChoices)
		_, _ = w.Write([]byte(`{"action":"geo"}`))
	}))
	defer srv.Close()

	resp, err := newTestClient(t, srv).Get(context.Background(), "/check")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusMultipleChoices, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.JSONEq(t, `{"action":"geo"}`, string(body))
}

// logCapture returns a context whose logger writes JSON records to the
// returned buffer.
func logCapture(t *testing.T) (context.Context, *bytes.Buffer) {
	t.Helper()
	buf := &bytes.Buffer{}
	logger := lablog.NewWithConfig(&lablog.Config{Writer: buf, Format: lablog.FormatJSON})
	return lablog.WithLogger(context.Background(), logger), buf
}

func TestGet_RedirectLogOmitsQueryAndUserinfo(t *testing.T) {
	target, _ := newRedirectTarget(t)
	srv, _ := newRedirectingServer(t, http.StatusFound, target.URL)
	ctx, buf := logCapture(t)

	host := strings.Replace(srv.URL, "http://", "http://user:pass@", 1)
	resp, err := newTestClient(t, srv).WithHost(host).Get(ctx, "/discover?username=secret-user&key=secret-key#frag") //nolint:bodyclose // no response on error

	requireRedirectError(t, resp, err, http.StatusFound)
	logged := buf.String()
	require.Contains(t, logged, srv.URL+"/api/v4/internal/discover")
	for _, leaked := range []string{"secret-user", "secret-key", "frag", "user:pass", "?"} {
		require.NotContains(t, logged, leaked)
	}
}

func TestGet_UnreachableLogOmitsQuery(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	ctx, buf := logCapture(t)

	resp, err := newTestClient(t, srv).Get(ctx, "/discover?username=secret-user") //nolint:bodyclose // no response on error

	require.Nil(t, resp)
	require.Error(t, err)
	logged := buf.String()
	require.Contains(t, logged, "Internal API unreachable")
	require.Contains(t, logged, srv.URL+"/api/v4/internal/discover")
	require.NotContains(t, logged, "secret-user")
}
