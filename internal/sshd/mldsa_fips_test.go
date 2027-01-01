//go:build fips140v1.0

package sshd

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// TestMLDSAUnavailableInFIPS140v1 checks that a build with the older Go
// Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0) leaves out ML-DSA. FIPS_MODE=1
// defaults to v1.26.0, which implements it, and x/crypto offers it on Go 1.27.
// A builder can still select v1.0.0, which the tests:fips:v1.0.0 CI job
// checks. x/crypto excludes ML-DSA with the fips140v1.0 build tag.
func TestMLDSAUnavailableInFIPS140v1(t *testing.T) {
	algorithms := ssh.SupportedAlgorithms()
	require.NotContains(t, algorithms.PublicKeyAuths, ssh.KeyAlgoMLDSA44Ed25519)
	require.NotContains(t, algorithms.HostKeys, ssh.KeyAlgoMLDSA44Ed25519)
}
