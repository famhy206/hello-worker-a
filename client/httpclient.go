// Package client provides functionality for interacting with HTTP clients
package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/clients/apierror"
)

const (
	socketBaseURL             = "http://unix"
	unixSocketProtocol        = "http+unix://"
	httpProtocol              = "http://"
	httpsProtocol             = "https://"
	defaultReadTimeoutSeconds = 300
	// Five seconds survives two lost SYNs and leaves room for a retry
	// within the 10s SSH key lookup.
	defaultConnectTimeoutSeconds = 5
	// Largest whole number of seconds that fits in a time.Duration.
	maxTimeoutSeconds       = uint64(math.MaxInt64 / time.Second)
	defaultRetryWaitMinimum = time.Second
	defaultRetryWaitMaximum = 15 * time.Second
	defaultRetryMax         = 2
)

// ErrCafileNotFound indicates that the specified CA file was not found
var ErrCafileNotFound = errors.New("cafile not found")

var systemCertPool = x509.SystemCertPool

// The 429 opt-out is carried per request in the context: WithHost shallow
// copies share one retryablehttp.Client, so per-request client settings would race.
type noRetryOnTooManyRequestsKey struct{}

// WithoutRetryOnTooManyRequests returns a context for which 429 responses are
// returned to the caller as-is instead of being retried, so they surface as a
// non-System APIError. Transport errors and retryable 5xx responses still retry.
func WithoutRetryOnTooManyRequests(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetryOnTooManyRequestsKey{}, true)
}

func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	// A 429 is handed back even if the context is done: the server did answer,
	// and surfacing it keeps it a non-System APIError instead of a transport error.
	if noRetry, _ := ctx.Value(noRetryOnTooManyRequestsKey{}).(bool); noRetry &&
		resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		return false, nil
	}

	return retryablehttp.DefaultRetryPolicy(ctx, resp, err)
}

// retryErrorHandler hands a final 429 back so it surfaces as a non-System APIError.
func retryErrorHandler(resp *http.Response, err error, numTries int) (*http.Response, error) {
	if err == nil && resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		return resp, nil
	}

	if resp != nil {
		_ = resp.Body.Close()
	}

	// DefaultRetryPolicy drops its error, so exhausted 5xx retries arrive with none.
	if err == nil {
		return nil, fmt.Errorf("giving up after %d attempt(s)", numTries)
	}

	// Wrapped because NewTransportAPIError checks the cause for context.Canceled.
	return nil, fmt.Errorf("giving up after %d attempt(s): %w", numTries, err)
}

// HTTPClient provides an HTTP client with retry capabilities.
// Fields other than Host must be safe to share across shallow copies,
// because GitlabNetClient.WithHost creates a copy with a different Host
// while sharing the same RetryableHTTP transport.
type HTTPClient struct {
	RetryableHTTP *retryablehttp.Client
	Host          string
}

type httpClientCfg struct {
	keyPath, certPath          string
	caFile, caPath             string
	retryWaitMin, retryWaitMax time.Duration
	retryMax                   int
	connectTimeoutSeconds      uint64
}

func (hcc httpClientCfg) HaveCertAndKey() bool { return hcc.keyPath != "" && hcc.certPath != "" }

// HTTPClientOpt provides options for configuring an HttpClient
type HTTPClientOpt func(*httpClientCfg)

// WithClientCert will configure the HttpClient to provide client certificates
// when connecting to a server.
func WithClientCert(certPath, keyPath string) HTTPClientOpt {
	return func(hcc *httpClientCfg) {
		hcc.keyPath = keyPath
		hcc.certPath = certPath
	}
}

// WithHTTPRetryOpts configures HTTP retry options for the HttpClient
func WithHTTPRetryOpts(waitMin, waitMax time.Duration, maxAttempts int) HTTPClientOpt {
	return func(hcc *httpClientCfg) {
		hcc.retryWaitMin = waitMin
		hcc.retryWaitMax = waitMax
		hcc.retryMax = maxAttempts
	}
}

// WithConnectTimeout bounds each connection attempt, DNS lookup included.
func WithConnectTimeout(timeoutSeconds uint64) HTTPClientOpt {
	return func(hcc *httpClientCfg) {
		hcc.connectTimeoutSeconds = timeoutSeconds
	}
}

func validateCaFile(filename string) error {
	if filename == "" {
		return nil
	}

	if _, err := os.Stat(filename); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("cannot find cafile '%s': %w", filename, ErrCafileNotFound)
		}

		return err
	}

	return nil
}

// NewHTTPClientWithOpts builds an HTTP client using the provided options
func NewHTTPClientWithOpts(gitlabURL, gitlabRelativeURLRoot, caFile, caPath string, readTimeoutSeconds uint64, opts []HTTPClientOpt) (*HTTPClient, error) {
	hcc := &httpClientCfg{
		caFile:       caFile,
		caPath:       caPath,
		retryWaitMin: defaultRetryWaitMinimum,
		retryWaitMax: defaultRetryWaitMaximum,
		retryMax:     defaultRetryMax,
	}

	for _, opt := range opts {
		opt(hcc)
	}

	dialer := &net.Dialer{Timeout: ConnectTimeout(hcc.connectTimeoutSeconds)}
	var transport *http.Transport
	var host string
	var err error
	switch {
	case strings.HasPrefix(gitlabURL, unixSocketProtocol):
		transport, host = buildSocketTransport(dialer, gitlabURL, gitlabRelativeURLRoot)
	case strings.HasPrefix(gitlabURL, httpProtocol):
		transport, host = buildHTTPTransport(dialer, gitlabURL)
	case strings.HasPrefix(gitlabURL, httpsProtocol):
		err = validateCaFile(caFile)
		if err != nil {
			return nil, err
		}
		transport, host, err = buildHTTPSTransport(dialer, *hcc, gitlabURL)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unknown GitLab URL prefix")
	}

	c := retryablehttp.NewClient()
	c.RetryMax = hcc.retryMax
	c.RetryWaitMax = hcc.retryWaitMax
	c.RetryWaitMin = hcc.retryWaitMin
	c.Logger = nil
	c.HTTPClient.Transport = NewTransport(transport)
	c.HTTPClient.Timeout = ReadTimeout(readTimeoutSeconds)
	c.PrepareRetry = refreshJWTBeforeRetry
	c.CheckRetry = checkRetry
	c.ErrorHandler = retryErrorHandler

	// The internal API (/api/v4/internal/*) must never be redirected. Go's
	// default redirect policy follows 3xx responses and, on a 301/302/303,
	// downgrades a POST to a GET and drops the body. That silently misroutes
	// internal API requests (e.g. to a public host that bounces http->https),
	// turning them into method-downgraded GETs that 404. Refuse to follow
	// redirects so they surface as errors instead; parseError reports any
	// status matching IsFollowedRedirect as a failure.
	c.HTTPClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	client := &HTTPClient{RetryableHTTP: c, Host: host}

	return client, nil
}

// IsFollowedRedirect forwards to apierror.IsFollowedRedirect.
func IsFollowedRedirect(code int) bool {
	return apierror.IsFollowedRedirect(code)
}

// IsSystemErrorStatus forwards to apierror.IsSystemErrorStatus.
func IsSystemErrorStatus(code int) bool {
	return apierror.IsSystemErrorStatus(code)
}

func buildSocketTransport(dialer *net.Dialer, gitlabURL, gitlabRelativeURLRoot string) (*http.Transport, string) {
	socketPath := strings.TrimPrefix(gitlabURL, unixSocketProtocol)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}

	host := socketBaseURL
	gitlabRelativeURLRoot = strings.Trim(gitlabRelativeURLRoot, "/")
	if gitlabRelativeURLRoot != "" {
		host = host + "/" + gitlabRelativeURLRoot
	}

	return transport, host
}

func buildHTTPSTransport(dialer *net.Dialer, hcc httpClientCfg, gitlabURL string) (*http.Transport, string, error) {
	certPool, err := systemCertPool()
	if err != nil {
		certPool = x509.NewCertPool()
	}

	if hcc.caFile != "" {
		addCertToPool(certPool, hcc.caFile)
	}

	if hcc.caPath != "" {
		fis, _ := os.ReadDir(hcc.caPath)
		for _, fi := range fis {
			if fi.IsDir() {
				continue
			}

			addCertToPool(certPool, filepath.Join(hcc.caPath, fi.Name()))
		}
	}

	// Equal to a new pool means no CA file or CA path added a certificate.
	if err != nil && certPool.Equal(x509.NewCertPool()) {
		return nil, "", err
	}

	tlsConfig := &tls.Config{
		RootCAs:    certPool,
		MinVersion: tls.VersionTLS12,
	}

	if hcc.HaveCertAndKey() {
		cert, loadErr := tls.LoadX509KeyPair(hcc.certPath, hcc.keyPath)
		if loadErr != nil {
			return nil, "", loadErr
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	transport := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: tlsConfig,
	}

	return transport, gitlabURL, nil
}

func addCertToPool(certPool *x509.CertPool, fileName string) {
	cert, err := os.ReadFile(filepath.Clean(fileName))
	if err == nil {
		certPool.AppendCertsFromPEM(cert)
	}
}

func buildHTTPTransport(dialer *net.Dialer, gitlabURL string) (*http.Transport, string) {
	return &http.Transport{
		DialContext: dialer.DialContext,
		// A custom DialContext turns off HTTP/2, which Cells-routed https:// requests use.
		ForceAttemptHTTP2: true,
	}, gitlabURL
}

// ReadTimeout returns the HTTP read timeout for the configured seconds.
// Zero or values that would overflow time.Duration fall back to the 300s default.
func ReadTimeout(timeoutSeconds uint64) time.Duration {
	return timeoutOrDefault(timeoutSeconds, defaultReadTimeoutSeconds*time.Second)
}

// ConnectTimeout returns the connection timeout for the configured seconds.
// Zero or values that would overflow time.Duration fall back to the 5s default.
func ConnectTimeout(timeoutSeconds uint64) time.Duration {
	return timeoutOrDefault(timeoutSeconds, defaultConnectTimeoutSeconds*time.Second)
}

func timeoutOrDefault(timeoutSeconds uint64, fallback time.Duration) time.Duration {
	if timeoutSeconds == 0 || timeoutSeconds > maxTimeoutSeconds {
		return fallback
	}

	return time.Duration(timeoutSeconds) * time.Second
}
