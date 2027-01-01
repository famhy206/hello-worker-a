package testhelper

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// SignCert signs cert with authority. Since x/crypto v0.59.0, SignCert refuses
// a certificate with no principals, which gitlab-sshd still accepts, so this
// signs those by hand the same way SignCert would.
func SignCert(t *testing.T, cert *ssh.Certificate, authority ssh.Signer) {
	t.Helper()

	if len(cert.ValidPrincipals) > 0 {
		require.NoError(t, cert.SignCert(rand.Reader, authority))
		return
	}

	cert.Nonce = make([]byte, 32)
	_, err := rand.Read(cert.Nonce)
	require.NoError(t, err)
	cert.SignatureKey = authority.PublicKey()

	c := *cert
	c.Signature = nil
	out := c.Marshal()
	data := out[:len(out)-4]

	if algSigner, ok := authority.(ssh.AlgorithmSigner); ok && authority.PublicKey().Type() == ssh.KeyAlgoRSA {
		cert.Signature, err = algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	} else {
		cert.Signature, err = authority.Sign(rand.Reader, data)
	}
	require.NoError(t, err)
}
