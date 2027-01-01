//go:build go1.27 && !fips140v1.0

package sshd

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"gitlab.com/gitlab-org/gitlab-shell/v14/client/testserver"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/config"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/testhelper"
)

func newMLDSASigner(t *testing.T) (ssh.Signer, *pem.Block) {
	t.Helper()

	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)

	return signer, block
}

// TestMLDSAKeys checks that gitlab-sshd accepts an ssh-mldsa44-ed25519 host key
// and user key, the key type OpenSSH 10.6 generates. Omnibus and the Helm chart
// leave public_key_algorithms empty, so x/crypto's defaults must include it.
func TestMLDSAKeys(t *testing.T) {
	hostSigner, hostBlock := newMLDSASigner(t)
	hostKeyFile := path.Join(t.TempDir(), "host.key")
	require.NoError(t, os.WriteFile(hostKeyFile, pem.EncodeToMemory(hostBlock), 0o600))

	userSigner, _ := newMLDSASigner(t)
	userKey := base64.RawStdEncoding.EncodeToString(userSigner.PublicKey().Marshal())

	url := testserver.StartSocketHTTPServer(t, []testserver.TestRequestHandler{
		{
			Path: authorizedKeysAPIPath,
			Handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("key") != userKey {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				fmt.Fprint(w, `{"id": 1000, "key": "key"}`)
			},
		},
	})

	for _, tc := range []struct {
		desc       string
		algorithms []string
	}{
		{desc: "default public key algorithms"},
		{desc: "configured public key algorithms", algorithms: []string{ssh.KeyAlgoMLDSA44Ed25519}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			cfg := &config.Config{
				GitlabURL: url,
				RootDir:   testRootDir,
				User:      user,
				Server: config.ServerConfig{
					Listen:                  testListenAddr,
					ConcurrentSessionsLimit: 1,
					HostKeyFiles:            []string{hostKeyFile},
					PublicKeyAlgorithms:     tc.algorithms,
				},
			}

			s, err := NewServer(cfg)
			require.NoError(t, err)
			go func() { s.ListenAndServe(context.Background()) }()
			t.Cleanup(func() { s.Shutdown() })
			verifyStatus(t, s, StatusReady)

			client, err := ssh.Dial("tcp", s.Addr(), &ssh.ClientConfig{
				User:              user,
				Auth:              []ssh.AuthMethod{ssh.PublicKeys(userSigner)},
				HostKeyAlgorithms: []string{ssh.KeyAlgoMLDSA44Ed25519},
				HostKeyCallback:   ssh.FixedHostKey(hostSigner.PublicKey()),
			})
			require.NoError(t, err)
			require.NoError(t, client.Close())
		})
	}
}

// TestMLDSACertificates checks that gitlab-sshd accepts an ssh-mldsa44-ed25519
// user certificate signed by an ssh-mldsa44-ed25519 CA, whether the CA is in
// trusted_user_ca_keys or found through the internal API.
func TestMLDSACertificates(t *testing.T) {
	const keyID = "mldsa-user"

	hostSigner, hostBlock := newMLDSASigner(t)
	hostKeyFile := path.Join(t.TempDir(), "host.key")
	require.NoError(t, os.WriteFile(hostKeyFile, pem.EncodeToMemory(hostBlock), 0o600))

	caSigner, _ := newMLDSASigner(t)
	caKeyFile := path.Join(t.TempDir(), "ca.pub")
	require.NoError(t, os.WriteFile(caKeyFile, ssh.MarshalAuthorizedKey(caSigner.PublicKey()), 0o600))
	caFingerprint := strings.TrimPrefix(ssh.FingerprintSHA256(caSigner.PublicKey()), "SHA256:")

	userSigner, _ := newMLDSASigner(t)
	cert := &ssh.Certificate{
		Key:         userSigner.PublicKey(),
		CertType:    ssh.UserCert,
		KeyId:       keyID,
		ValidAfter:  uint64(time.Now().Add(-time.Minute).Unix()), //nolint:gosec // G115: positive Unix time
		ValidBefore: uint64(time.Now().Add(time.Hour).Unix()),    //nolint:gosec // G115: positive Unix time
	}
	testhelper.SignCert(t, cert, caSigner)
	certSigner, err := ssh.NewCertSigner(cert, userSigner)
	require.NoError(t, err)

	for _, tc := range []struct {
		desc      string
		trustedCA []string
		apiTrusts bool
	}{
		{desc: "CA in trusted_user_ca_keys", trustedCA: []string{caKeyFile}},
		{desc: "CA found through the internal API", apiTrusts: true},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			// The API rejects the CA in the file case, so that case fails if the
			// server falls back to the API instead of trusting the file.
			url := testserver.StartSocketHTTPServer(t, []testserver.TestRequestHandler{
				{
					Path: authorizedCertsAPIPath,
					Handler: func(w http.ResponseWriter, r *http.Request) {
						if !tc.apiTrusts || r.URL.Query().Get("key") != caFingerprint || r.URL.Query().Get("user_identifier") != keyID {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						fmt.Fprintf(w, `{ "success": true, "username": %q, "instance": true }`, keyID)
					},
				},
			})

			cfg := &config.Config{
				GitlabURL: url,
				RootDir:   testRootDir,
				User:      user,
				Server: config.ServerConfig{
					Listen:                  testListenAddr,
					ConcurrentSessionsLimit: 1,
					HostKeyFiles:            []string{hostKeyFile},
					TrustedUserCAKeys:       tc.trustedCA,
				},
			}

			s, err := NewServer(cfg)
			require.NoError(t, err)
			go func() { s.ListenAndServe(context.Background()) }()
			t.Cleanup(func() { s.Shutdown() })
			verifyStatus(t, s, StatusReady)

			client, err := ssh.Dial("tcp", s.Addr(), &ssh.ClientConfig{
				User:              user,
				Auth:              []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
				HostKeyAlgorithms: []string{ssh.KeyAlgoMLDSA44Ed25519},
				HostKeyCallback:   ssh.FixedHostKey(hostSigner.PublicKey()),
			})
			require.NoError(t, err)
			require.NoError(t, client.Close())
		})
	}
}
