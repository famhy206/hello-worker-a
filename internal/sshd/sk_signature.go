package sshd

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// verifyCertSignature verifies a certificate's CA signature as upstream
// CheckCert does. CheckCert waives the user-presence (UP) flag on a signature
// from a security-key CA, through the unexported skKeyWithoutUP, because that
// flag says nothing about whether the user is present now. A CA created with
// no-touch-required leaves it clear, so a plain Verify would reject it.
func verifyCertSignature(cert *ssh.Certificate) error {
	data := certBytesForSigning(cert)

	switch cert.SignatureKey.Type() {
	case ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoSKED25519:
		return verifySKSignatureWithoutUP(cert.SignatureKey, data, cert.Signature)
	default:
		return cert.SignatureKey.Verify(data, cert.Signature)
	}
}

// verifySKSignatureWithoutUP mirrors x/crypto's skECDSAPublicKey.Verify and
// skEd25519PublicKey.Verify, without the user-presence check.
// TestCheckCertTracksUpstream fails when those functions change.
func verifySKSignatureWithoutUP(key ssh.PublicKey, data []byte, sig *ssh.Signature) error {
	if sig == nil {
		return errors.New("ssh: missing signature")
	}
	if sig.Format != key.Type() {
		return fmt.Errorf("ssh: signature type %q for key type %q", sig.Format, key.Type())
	}

	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return fmt.Errorf("ssh: unexpected key type %T", key)
	}

	signed, err := skSignedData(key, data, sig)
	if err != nil {
		return err
	}

	switch pub := cryptoKey.CryptoPublicKey().(type) {
	case *ecdsa.PublicKey:
		var ecSig struct {
			R *big.Int
			S *big.Int
		}
		if err := ssh.Unmarshal(sig.Blob, &ecSig); err != nil {
			return err
		}

		digest := sha256.Sum256(signed)
		if !ecdsa.Verify(pub, digest[:], ecSig.R, ecSig.S) {
			return errors.New("ssh: signature did not verify")
		}
	case ed25519.PublicKey:
		if l := len(pub); l != ed25519.PublicKeySize {
			return fmt.Errorf("invalid size %d for Ed25519 public key", l)
		}

		var edSig struct {
			Signature []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(sig.Blob, &edSig); err != nil {
			return err
		}

		if !ed25519.Verify(pub, signed, edSig.Signature) {
			return errors.New("ssh: signature did not verify")
		}
	default:
		return fmt.Errorf("ssh: unexpected security key type %T", pub)
	}

	return nil
}

// skSignedData returns the bytes a security key signs for data: the digests of
// its application and of data around the signature's flags and counter.
func skSignedData(key ssh.PublicKey, data []byte, sig *ssh.Signature) ([]byte, error) {
	application, err := skApplication(key)
	if err != nil {
		return nil, err
	}

	var skf struct {
		Flags   byte
		Counter uint32
	}
	if err := ssh.Unmarshal(sig.Rest, &skf); err != nil {
		return nil, err
	}

	appDigest := sha256.Sum256([]byte(application))
	dataDigest := sha256.Sum256(data)
	signed := make([]byte, 0, len(appDigest)+1+4+len(dataDigest))
	signed = append(signed, appDigest[:]...)
	signed = append(signed, skf.Flags)
	signed = binary.BigEndian.AppendUint32(signed, skf.Counter)
	signed = append(signed, dataDigest[:]...)

	return signed, nil
}

// skApplication returns the application string of a security key, which
// x/crypto keeps unexported. It is the last field of the key's wire format.
func skApplication(key ssh.PublicKey) (string, error) {
	switch key.Type() {
	case ssh.KeyAlgoSKECDSA256:
		var w struct {
			Type        string
			Curve       string
			KeyBytes    []byte
			Application string
		}
		if err := ssh.Unmarshal(key.Marshal(), &w); err != nil {
			return "", err
		}
		return w.Application, nil
	case ssh.KeyAlgoSKED25519:
		var w struct {
			Type        string
			KeyBytes    []byte
			Application string
		}
		if err := ssh.Unmarshal(key.Marshal(), &w); err != nil {
			return "", err
		}
		return w.Application, nil
	default:
		return "", fmt.Errorf("ssh: %q is not a security key", key.Type())
	}
}
