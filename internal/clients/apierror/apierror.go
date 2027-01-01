// Package apierror parses and classifies error and redirect responses from the
// GitLab internal API.
package apierror

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const tooManyRequestsFallback = "This endpoint has been requested too many times. Try again later."

// ParsedError holds the parsed message, HTTP status code, and system-error
// classification extracted from a failed or redirected internal API response.
type ParsedError struct {
	Msg        string
	StatusCode int
	System     bool
}

type errorResponse struct {
	Message string `json:"message"`
}

// IsFollowedRedirect reports whether code is one of the redirect statuses that
// http.Client would follow, i.e. the ones a CheckRedirect hook intercepts. A
// followed redirect downgrades a POST to a GET on 301/302/303 and drops the
// body, so internal API clients refuse them and treat them as errors.
//
// 300 Multiple Choices and 304/305/306 are deliberately excluded: Go does not
// follow them, and the GitLab internal API uses 300 for custom actions (e.g.
// Geo) whose body must be parsed normally.
func IsFollowedRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// IsSystemErrorStatus reports whether an HTTP status from the internal API
// unambiguously indicates a gitlab-shell/infrastructure failure. Transport-layer
// logging and APIError.System both use this status-only classification.
//
//   - Followed redirects (301/302/303/307/308): misroute → system.
//   - 400 Bad Request: shell-facing internal API endpoints map policy outcomes
//     to 401/403/404/422; a 400 indicates a malformed request from
//     gitlab-shell, such as grape parameter-validation failures or bad_request!
//     on a corrupt gitaly_client_context_bin → system.
//   - 5xx: server-side failure → system.
//
// Other 4xx responses (401/403/404/422/429) are expected policy responses.
// ParseError reuses this function so that error-level logging and the error-SLI
// (APIError.System) classification agree.
func IsSystemErrorStatus(code int) bool {
	return IsFollowedRedirect(code) || code == http.StatusBadRequest || code >= 500
}

// RedirectMessage formats the error message for a disallowed internal API redirect.
func RedirectMessage(resp *http.Response) string {
	return fmt.Sprintf("Internal API returned redirect (%d) to %q", resp.StatusCode, resp.Header.Get("Location"))
}

// ParseError inspects an HTTP response from the internal API and returns a
// *ParsedError when the status indicates a failure or a disallowed redirect, or
// nil for 2xx and non-redirect 3xx responses (such as 300 Multiple Choices or
// 304 Not Modified). It closes resp.Body when returning a non-nil error.
func ParseError(resp *http.Response) *ParsedError {
	// Redirects are never followed for internal API requests (see
	// client.NewHTTPClientWithOpts). If one of the redirect status codes that Go's
	// client would otherwise follow comes back, the request was misrouted to a
	// host that wants to redirect us; surface it instead of treating it as
	// success and silently parsing the redirect body. Note 300 Multiple Choices
	// is NOT a redirect here: the internal API uses it for custom actions (e.g.
	// Geo) and its body must be parsed normally.
	if IsFollowedRedirect(resp.StatusCode) {
		defer func() { _ = resp.Body.Close() }()
		return &ParsedError{
			Msg:        RedirectMessage(resp),
			StatusCode: resp.StatusCode,
			System:     true,
		}
	}

	if resp.StatusCode >= 200 && resp.StatusCode <= 399 {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return &ParsedError{
			Msg:        tooManyRequestsMessage(resp.Body),
			StatusCode: resp.StatusCode,
			System:     IsSystemErrorStatus(resp.StatusCode),
		}
	}

	parsedResponse := &errorResponse{}
	if err := json.NewDecoder(resp.Body).Decode(parsedResponse); err != nil || parsedResponse.Message == "" {
		// No structured message to interpret: the body is not JSON, or it is JSON
		// without a "message" (for example {"error":"..."} or null), which would
		// otherwise surface as an empty error. Classify by status code so this agrees
		// with the transport-layer logging (IsSystemErrorStatus): only followed
		// redirects, 400, and 5xx are treated as system failures. A non-system 4xx
		// with an empty or unparseable body (e.g. a 404 for an unknown SSH key) is
		// still an expected client/policy response and must not count toward the
		// error SLIs.
		return &ParsedError{
			Msg:        fmt.Sprintf("Internal API error (%v)", resp.StatusCode),
			StatusCode: resp.StatusCode,
			System:     IsSystemErrorStatus(resp.StatusCode),
		}
	}

	// A decoded {"message":...} body is a structured response from the API.
	// Classify via IsSystemErrorStatus so logging and SLI classification agree:
	// followed redirects, 400, and 5xx are system failures; other 4xx (e.g. 403
	// or 404) are expected policy responses.
	return &ParsedError{
		Msg:        parsedResponse.Message,
		StatusCode: resp.StatusCode,
		System:     IsSystemErrorStatus(resp.StatusCode),
	}
}

// Rails rate limited responses return {"message":{"error":"..."}}, which doesn't decode
// into errorResponse. The text can vary by rate limit, so pass the text unchanged to the client.
func tooManyRequestsMessage(body io.Reader) string {
	var parsed struct {
		Message json.RawMessage `json:"message"`
	}
	if err := json.NewDecoder(body).Decode(&parsed); err != nil {
		return tooManyRequestsFallback
	}

	var message string
	if err := json.Unmarshal(parsed.Message, &message); err == nil && message != "" {
		return message
	}

	var nested struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(parsed.Message, &nested); err == nil && nested.Error != "" {
		return nested.Error
	}

	return tooManyRequestsFallback
}
