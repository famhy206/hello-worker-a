package gitlab_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"gitlab.com/gitlab-org/gitlab-shell/v14/client"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/clients/gitlab"
)

func TestHealthcheckClient_Check_Success(t *testing.T) {
	expectedResponse := gitlab.HealthcheckResponse{
		APIVersion:     "1.0",
		GitlabVersion:  "15.0.0",
		GitlabRevision: "abc123",
		Redis:          true,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(expectedResponse); err != nil {
			t.Errorf("failed to encode response: %v", err)
		}
	}))
	defer srv.Close()

	hc := gitlab.NewHealthcheckClient(newTestClient(t, srv))
	resp, err := hc.Check(context.Background())

	require.NoError(t, err)
	require.Equal(t, expectedResponse.Redis, resp.Redis)
	require.Equal(t, expectedResponse.APIVersion, resp.APIVersion)
}

func TestHealthcheckClient_Check_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	hc := gitlab.NewHealthcheckClient(newTestClient(t, srv))
	_, err := hc.Check(context.Background())

	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.Equal(t, "Internal API error (502)", apiErr.Msg)
	require.Equal(t, http.StatusBadGateway, apiErr.StatusCode)
	require.True(t, apiErr.System)
}

func TestHealthcheckClient_Check_StatusClassification(t *testing.T) {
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
			body:       `{"message":"forbidden"}`,
			wantMsg:    "forbidden",
			wantSystem: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			_, err := gitlab.NewHealthcheckClient(newTestClient(t, srv)).Check(context.Background())

			var apiErr *client.APIError
			require.ErrorAs(t, err, &apiErr)
			require.NotNil(t, apiErr)
			require.Equal(t, tc.wantMsg, apiErr.Msg)
			require.Equal(t, tc.status, apiErr.StatusCode)
			require.Equal(t, tc.wantSystem, apiErr.System)
		})
	}
}

func TestHealthcheckClient_Check_InvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("invalid json"))
	}))
	defer srv.Close()

	hc := gitlab.NewHealthcheckClient(newTestClient(t, srv))
	_, err := hc.Check(context.Background())
	require.EqualError(t, err, "parsing failed")
}

func TestHealthcheckClient_Check_RefusesRedirect(t *testing.T) {
	target, hits := newRedirectTarget(t)
	srv, _ := newRedirectingServer(t, http.StatusTemporaryRedirect, target.URL+"/check")

	_, err := gitlab.NewHealthcheckClient(newTestClient(t, srv)).Check(context.Background())

	var apiErr *client.APIError
	require.ErrorAs(t, err, &apiErr)
	require.NotNil(t, apiErr)
	require.True(t, apiErr.System)
	require.Equal(t, http.StatusTemporaryRedirect, apiErr.StatusCode)
	require.Zero(t, hits.Load())
}
