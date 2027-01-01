package deps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/config"
)

func TestNew(t *testing.T) {
	d, err := New(&config.Config{GitlabURL: "http://localhost"})
	require.NoError(t, err)
	require.NotNil(t, d.GitLab)
}

func TestGitLabClientRecordsHTTPMetrics(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v4/internal/check", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	d, err := New(&config.Config{GitlabURL: server.URL, Secret: "s"})
	require.NoError(t, err)

	before := successfulGetRequestsTotal(t)

	response, err := d.GitLab.Get(context.Background(), "/check")
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	require.InDelta(t, before+1, successfulGetRequestsTotal(t), 0)
}

func successfulGetRequestsTotal(t *testing.T) float64 {
	t.Helper()

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)

	for _, family := range families {
		if family.GetName() != "gitlab_shell_http_requests_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, pair := range metric.GetLabel() {
				labels[pair.GetName()] = pair.GetValue()
			}
			if labels["code"] == "200" && labels["method"] == "get" {
				return metric.GetCounter().GetValue()
			}
		}
	}

	return 0
}
