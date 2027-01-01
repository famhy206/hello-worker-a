// Command keygen writes a throwaway SSH host key in OpenSSH private key format
// for the ssh-audit harness.
//
// It replaces ssh-keygen, which the FIPS CI image does not ship and which no
// CI image ships new enough to generate ML-DSA keys. OpenSSH added
// ssh-mldsa44-ed25519 in 10.6, but Debian trixie has 10.0 and RHEL 9 and 10
// have 9.9.
//
// Usage:
//
//	keygen <rsa|ecdsa|ed25519|mldsa44-ed25519> <file>
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: keygen <rsa|ecdsa|ed25519|mldsa44-ed25519> <file>")
		os.Exit(2)
	}

	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintf(os.Stderr, "keygen: %v\n", err)
		os.Exit(1)
	}
}

func run(keyType, path string) error {
	key, err := generateKey(keyType)
	if err != nil {
		return err
	}

	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return err
	}

	// run.sh passes a file in its own temporary directory.
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o600) //nolint:gosec
}

// generateKey matches the keys the harness made with ssh-keygen: RSA 4096,
// ECDSA P-256 and Ed25519. ML-DSA fails on Go 1.26 and with the Go
// Cryptographic Module v1.0.0, which leave it out.
func generateKey(keyType string) (crypto.PrivateKey, error) {
	switch keyType {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ecdsa":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case "mldsa44-ed25519":
		key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
		if errors.Is(err, errors.ErrUnsupported) {
			return nil, fmt.Errorf("%w: ML-DSA needs Go 1.27 or later and, with FIPS_MODE=1, a Go Cryptographic Module newer than v1.0.0", err)
		}
		return key, err
	default:
		return nil, fmt.Errorf("unsupported key type %q", keyType)
	}
}
