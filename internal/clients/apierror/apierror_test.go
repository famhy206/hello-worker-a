package apierror

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type trackingReadCloser struct {
	io.Reader
	closed bool
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

func TestIsFollowedRedirect(t *testing.T) {
	followed := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}
	for _, code := range followed {
		assert.True(t, IsFollowedRedirect(code), "expected %d to be followed redirect", code)
	}

	notFollowed := []int{
		http.StatusOK,
		http.StatusMultipleChoices,
		http.StatusNotModified,
		http.StatusBadRequest,
		http.StatusInternalServerError,
	}
	for _, code := range notFollowed {
		assert.False(t, IsFollowedRedirect(code), "expected %d not to be followed redirect", code)
	}
}

func TestIsSystemErrorStatus(t *testing.T) {
	systemCodes := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusBadRequest,
		http.StatusInternalServerError,
		http.StatusBadGateway,
	}
	for _, code := range systemCodes {
		assert.True(t, IsSystemErrorStatus(code), "expected %d to be system error", code)
	}

	nonSystemCodes := []int{
		http.StatusOK,
		http.StatusMultipleChoices,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusUnprocessableEntity,
		http.StatusTooManyRequests,
	}
	for _, code := range nonSystemCodes {
		assert.False(t, IsSystemErrorStatus(code), "expected %d not to be system error", code)
	}
}

func TestRedirectMessage(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"https://gitlab.example.com/login"}},
	}
	assert.Equal(t, `Internal API returned redirect (302) to "https://gitlab.example.com/login"`, RedirectMessage(resp))
}

func TestParseError(t *testing.T) {
	t.Run("returns nil for 2xx and non-redirect 3xx", func(t *testing.T) {
		for _, code := range []int{http.StatusOK, http.StatusNoContent, http.StatusMultipleChoices, http.StatusNotModified} {
			body := &trackingReadCloser{Reader: strings.NewReader(`{}`)}
			resp := &http.Response{StatusCode: code, Body: body}
			assert.Nil(t, ParseError(resp))
			assert.False(t, body.closed)
		}
	})

	t.Run("returns system error and closes body on followed redirect", func(t *testing.T) {
		body := &trackingReadCloser{Reader: strings.NewReader("redirecting")}
		resp := &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://example.com/next"}},
			Body:       body,
		}
		parsed := ParseError(resp)
		require.NotNil(t, parsed)
		assert.Equal(t, `Internal API returned redirect (302) to "https://example.com/next"`, parsed.Msg)
		assert.Equal(t, http.StatusFound, parsed.StatusCode)
		assert.True(t, parsed.System)
		assert.True(t, body.closed)
	})

	t.Run("parses 429 rate-limit variants", func(t *testing.T) {
		cases := []struct {
			name string
			body string
			want string
		}{
			{name: "nested error", body: `{"message":{"error":"Retry later"}}`, want: "Retry later"},
			{name: "string message", body: `{"message":"Slow down"}`, want: "Slow down"},
			{name: "empty nested error", body: `{"message":{"error":""}}`, want: tooManyRequestsFallback},
			{name: "invalid json", body: `not-json`, want: tooManyRequestsFallback},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := &trackingReadCloser{Reader: strings.NewReader(tc.body)}
				resp := &http.Response{StatusCode: http.StatusTooManyRequests, Body: body}
				parsed := ParseError(resp)
				require.NotNil(t, parsed)
				assert.Equal(t, tc.want, parsed.Msg)
				assert.Equal(t, http.StatusTooManyRequests, parsed.StatusCode)
				assert.False(t, parsed.System)
				assert.True(t, body.closed)
			})
		}
	})

	t.Run("classifies 4xx and 5xx responses", func(t *testing.T) {
		cases := []struct {
			name       string
			code       int
			body       string
			wantMsg    string
			wantSystem bool
		}{
			{name: "400 with message", code: http.StatusBadRequest, body: `{"message":"bad param"}`, wantMsg: "bad param", wantSystem: true},
			{name: "404 empty body", code: http.StatusNotFound, body: ``, wantMsg: "Internal API error (404)", wantSystem: false},
			{name: "403 structured", code: http.StatusForbidden, body: `{"message":"denied"}`, wantMsg: "denied", wantSystem: false},
			{name: "502 non-json", code: http.StatusBadGateway, body: `bad gateway`, wantMsg: "Internal API error (502)", wantSystem: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body := &trackingReadCloser{Reader: strings.NewReader(tc.body)}
				resp := &http.Response{StatusCode: tc.code, Body: body}
				parsed := ParseError(resp)
				require.NotNil(t, parsed)
				assert.Equal(t, tc.wantMsg, parsed.Msg)
				assert.Equal(t, tc.code, parsed.StatusCode)
				assert.Equal(t, tc.wantSystem, parsed.System)
				assert.True(t, body.closed)
			})
		}
	})
}
