package gitlab

import (
	"context"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildTransport_ConnectTimeout(t *testing.T) {
	originalResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = originalResolver })
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	for _, url := range []string{"http://gitlab.invalid.:8181", "https://gitlab.invalid.:8181"} {
		t.Run(url, func(t *testing.T) {
			roundTripper, _, err := buildTransport(&Config{GitlabURL: url, ConnectTimeoutSeconds: 1})
			require.NoError(t, err)
			transport := roundTripper.(*http.Transport)
			// Ends a stalled lookup if the connect timeout stops working.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			start := time.Now()

			_, err = transport.DialContext(ctx, "tcp", "gitlab.invalid.:8181")

			var netError net.Error
			require.ErrorAs(t, err, &netError)
			assert.True(t, netError.Timeout())
			assert.Less(t, time.Since(start), 3*time.Second)
		})
	}
}

func TestHTTPClientRoutedHTTPSUsesHTTP2(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	cfg := &Config{GitlabURL: "http://localhost:3000", Secret: "test-secret"}
	roundTripper, _, err := buildTransport(cfg)
	require.NoError(t, err)
	transport := roundTripper.(*http.Transport)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	defer transport.CloseIdleConnections()

	client, err := New(cfg)
	require.NoError(t, err)
	client.inner.HTTPClient().Transport = transport

	response, err := client.WithHost(server.URL).Get(t.Context(), "/check")
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, 2, response.ProtoMajor)
	assert.Equal(t, "h2", response.TLS.NegotiatedProtocol)
}

func TestNew_ReadTimeout(t *testing.T) {
	cases := []struct {
		name               string
		readTimeoutSeconds uint64
		wantTimeout        time.Duration
	}{
		{"default", 0, 300 * time.Second},
		{"configured", 10, 10 * time.Second},
		{"overflow", math.MaxUint64, 300 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(&Config{
				GitlabURL:          "http://localhost",
				Secret:             "test-secret",
				ReadTimeoutSeconds: tc.readTimeoutSeconds,
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantTimeout, c.inner.HTTPClient().Timeout)
		})
	}
}

func TestLoggableURL_StripsQueryFragmentAndUserinfo(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://user:pass@localhost:8080/api/v4/internal/discover?username=alice&key=abc#frag", nil)
	require.NoError(t, err)

	require.Equal(t, "http://localhost:8080/api/v4/internal/discover", loggableURL(req))
}
