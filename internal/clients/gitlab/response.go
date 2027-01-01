package gitlab

import (
	"encoding/json"
	"errors"
	"net/http"

	"gitlab.com/gitlab-org/gitlab-shell/v14/client"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/clients/apierror"
)

// ParseJSON decodes a successful (2xx and any non-redirect 3xx) HTTP response
// body into dst, returning a *client.APIError for error and redirect responses
// (via apierror.ParseError) or errors.New("parsing failed") when decoding a 2xx
// or non-redirect 3xx body fails.
func ParseJSON(resp *http.Response, dst any) error {
	if parsed := apierror.ParseError(resp); parsed != nil {
		return &client.APIError{
			Msg:        parsed.Msg,
			StatusCode: parsed.StatusCode,
			System:     parsed.System,
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		return errors.New("parsing failed")
	}
	return nil
}
