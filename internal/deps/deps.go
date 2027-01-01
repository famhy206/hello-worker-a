// Package deps owns runtime clients so configuration loading has no client lifecycle.
package deps

import (
	"fmt"

	"gitlab.com/gitlab-org/gitlab-shell/v14/client"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/config"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/metrics"
)

// Deps keeps clients shared across commands and SSH connections in a process.
type Deps struct {
	// GitLab is shared: do not mutate it with SetUserAgent. Use WithHost for routing.
	GitLab *client.GitlabNetClient
}

// New must run after config overrides, since clients capture URLs and credentials.
func New(cfg *config.Config) (*Deps, error) {
	httpClient, err := client.NewHTTPClientWithOpts(
		cfg.GitlabURL,
		cfg.GitlabRelativeURLRoot,
		cfg.HTTPSettings.CaFile,
		cfg.HTTPSettings.CaPath,
		cfg.HTTPSettings.ReadTimeoutSeconds,
		[]client.HTTPClientOpt{client.WithConnectTimeout(cfg.HTTPSettings.ConnectTimeoutSeconds)},
	)
	if err != nil {
		return nil, fmt.Errorf("error creating http client: %w", err)
	}
	httpClient.RetryableHTTP.HTTPClient.Transport = metrics.NewRoundTripper(httpClient.RetryableHTTP.HTTPClient.Transport)

	gl, err := client.NewGitlabNetClient(cfg.HTTPSettings.User, cfg.HTTPSettings.Password, cfg.Secret, httpClient)
	if err != nil {
		return nil, fmt.Errorf("error creating GitLab client: %w", err)
	}

	return &Deps{GitLab: gl}, nil
}
