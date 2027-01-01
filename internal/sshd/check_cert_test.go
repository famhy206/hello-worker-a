package sshd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"math/big"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/testhelper"
)

const (
	errCertExpired             = "ssh: cert has expired"
	errCertNotYetValid         = "ssh: cert is not yet valid"
	errCertBadSignature        = "ssh: certificate signature does not verify"
	forceCommandOption         = "force-command"
	errUnsupportedForceCommand = `ssh: unsupported critical option "force-command" in certificate`
	otherPrincipal             = "other"
	tamperedKeyID              = "admin@example.com"
	certsGoFile                = "certs.go"
	certCheckerType            = "CertChecker"
)

// upstreamCertCodeHash is the SHA-256 of x/crypto's CertChecker.Authenticate,
// CertChecker.CheckCert, Certificate.bytesForSigning, skKeyWithoutUP and the
// Verify methods of both security-key types, printed without comments.
// handleUserCertificate does the checks in Authenticate, and checkCert,
// certBytesForSigning and verifySKSignatureWithoutUP are based on the rest.
const upstreamCertCodeHash = "adf8d881cd67c29fc3905f2a04a8756c34a9374e03ac96c72a972a349b07a41a"

// TestCheckCertTracksUpstream fails when an x/crypto bump changes the upstream
// code that handleUserCertificate and checkCert follow, so a reviewer can carry
// over any fix.
func TestCheckCertTracksUpstream(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/crypto").Output()
	require.NoError(t, err)
	dir := strings.TrimSpace(string(out))
	require.NotEmpty(t, dir, "x/crypto source not found, run go mod download")

	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	var buf bytes.Buffer
	for _, fn := range []struct{ file, recv, name string }{
		{certsGoFile, certCheckerType, "Authenticate"},
		{certsGoFile, certCheckerType, "CheckCert"},
		{certsGoFile, "Certificate", "bytesForSigning"},
		{"server.go", "", "skKeyWithoutUP"},
		{"keys.go", "skECDSAPublicKey", "Verify"},
		{"keys.go", "skEd25519PublicKey", "Verify"},
	} {
		file, ok := files[fn.file]
		if !ok {
			// Without parser.ParseComments, most comment-only changes don't change the hash.
			file, err = parser.ParseFile(fset, filepath.Join(dir, "ssh", fn.file), nil, 0)
			require.NoError(t, err)
			files[fn.file] = file
		}

		var decl *ast.FuncDecl
		for _, d := range file.Decls {
			if d, ok := d.(*ast.FuncDecl); ok && d.Name.Name == fn.name && receiverName(d) == fn.recv {
				decl = d
			}
		}
		require.NotNil(t, decl, "%s.%s not found in x/crypto ssh/%s", fn.recv, fn.name, fn.file)
		require.NoError(t, printer.Fprint(&buf, fset, decl))
	}

	sum := sha256.Sum256(buf.Bytes())
	require.Equal(t, upstreamCertCodeHash, hex.EncodeToString(sum[:]),
		"x/crypto changed the certificate or security-key verification code. Compare it "+
			"with handleUserCertificate, checkCert, certBytesForSigning and "+
			"verifySKSignatureWithoutUP, carry over any fix, then update upstreamCertCodeHash.")
}

// receiverName returns the type name of a method's receiver, or "" for a
// function.
func receiverName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}

	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if ident, ok := typ.(*ast.Ident); ok {
		return ident.Name
	}

	return ""
}

func newSigner(t *testing.T, key any) ssh.Signer {
	t.Helper()

	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)

	return signer
}

// skUserPresent is the user-presence (UP) flag in a security-key signature.
const skUserPresent = 0x01

// skSigner signs like a FIDO security key, for a CA or a user. flags sets the
// user-presence flag, which a key created with no-touch-required leaves clear.
type skSigner struct {
	pub     ssh.PublicKey
	ecdsa   *ecdsa.PrivateKey
	ed25519 ed25519.PrivateKey
	flags   byte
}

const skTestApplication = "ssh:"

func newSKSigner(t *testing.T, keyType string, flags byte) *skSigner {
	t.Helper()

	s := &skSigner{flags: flags}
	var wire []byte
	switch keyType {
	case ssh.KeyAlgoSKECDSA256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		ecdhKey, err := key.PublicKey.ECDH()
		require.NoError(t, err)
		s.ecdsa = key
		wire = ssh.Marshal(struct {
			Type, Curve string
			Key         []byte
			Application string
		}{keyType, "nistp256", ecdhKey.Bytes(), skTestApplication})
	case ssh.KeyAlgoSKED25519:
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		s.ed25519 = key
		wire = ssh.Marshal(struct {
			Type        string
			Key         []byte
			Application string
		}{keyType, pub, skTestApplication})
	default:
		require.FailNow(t, "unsupported security key type", keyType)
	}

	pub, err := ssh.ParsePublicKey(wire)
	require.NoError(t, err)
	s.pub = pub

	return s
}

func (s *skSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *skSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	const counter = 1
	appDigest := sha256.Sum256([]byte(skTestApplication))
	dataDigest := sha256.Sum256(data)
	signed := slices.Concat(appDigest[:], []byte{s.flags}, binary.BigEndian.AppendUint32(nil, counter), dataDigest[:])

	var blob []byte
	if s.ecdsa != nil {
		digest := sha256.Sum256(signed)
		r, ss, err := ecdsa.Sign(rand, s.ecdsa, digest[:])
		if err != nil {
			return nil, err
		}
		blob = ssh.Marshal(struct{ R, S *big.Int }{r, ss})
	} else {
		blob = ed25519.Sign(s.ed25519, signed)
	}

	return &ssh.Signature{
		Format: s.pub.Type(),
		Blob:   blob,
		Rest: ssh.Marshal(struct {
			Flags   byte
			Counter uint32
		}{s.flags, counter}),
	}, nil
}

func newTestCert(t *testing.T, ca ssh.Signer, now time.Time, principals []string, modify, tamper func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()

	cert := &ssh.Certificate{
		CertType:        ssh.UserCert,
		Key:             rsaPublicKey(t),
		KeyId:           "user@example.com",
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-time.Hour).Unix()),
		ValidBefore:     uint64(now.Add(time.Hour).Unix()),
	}
	if modify != nil {
		modify(cert)
	}
	testhelper.SignCert(t, cert, ca)
	if tamper != nil {
		tamper(cert)
	}

	return cert
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestCheckCertMatchesUpstream checks that checkCert treats a certificate with
// no principals the way upstream CheckCert treats the same certificate with the
// user as its principal.
func TestCheckCertMatchesUpstream(t *testing.T) {
	now := time.Now()
	nowUnix := uint64(now.Unix())

	rsaCA, _ := createCAKeyPair(t)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edCA := newSigner(t, edKey)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecCA := newSigner(t, ecKey)
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherCA := newSigner(t, otherKey)
	skECCA := newSKSigner(t, ssh.KeyAlgoSKECDSA256, skUserPresent)
	skECNoTouchCA := newSKSigner(t, ssh.KeyAlgoSKECDSA256, 0)
	skEdCA := newSKSigner(t, ssh.KeyAlgoSKED25519, skUserPresent)
	skEdNoTouchCA := newSKSigner(t, ssh.KeyAlgoSKED25519, 0)

	testCases := []struct {
		desc        string
		ca          ssh.Signer
		modify      func(*ssh.Certificate)
		tamper      func(*ssh.Certificate)
		expectedErr string
	}{
		{
			desc: "valid, RSA CA",
			ca:   rsaCA,
		}, {
			desc: "valid, Ed25519 CA",
			ca:   edCA,
		}, {
			desc: "valid, ECDSA CA",
			ca:   ecCA,
		}, {
			desc: "valid, security-key ECDSA CA",
			ca:   skECCA,
		}, {
			desc: "valid, security-key ECDSA CA without user presence",
			ca:   skECNoTouchCA,
		}, {
			desc: "valid, security-key Ed25519 CA",
			ca:   skEdCA,
		}, {
			desc: "valid, security-key Ed25519 CA without user presence",
			ca:   skEdNoTouchCA,
		}, {
			desc:   "host certificate type is not checked here",
			ca:     edCA,
			modify: func(c *ssh.Certificate) { c.CertType = ssh.HostCert },
		}, {
			desc:   "no expiry",
			ca:     edCA,
			modify: func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity },
		}, {
			desc:   "valid from now",
			ca:     edCA,
			modify: func(c *ssh.Certificate) { c.ValidAfter = nowUnix },
		}, {
			desc:        "expires now",
			ca:          edCA,
			modify:      func(c *ssh.Certificate) { c.ValidBefore = nowUnix },
			expectedErr: errCertExpired,
		}, {
			desc:        "not yet valid",
			ca:          edCA,
			modify:      func(c *ssh.Certificate) { c.ValidAfter = nowUnix + 60 },
			expectedErr: errCertNotYetValid,
		}, {
			desc:        "expired",
			ca:          edCA,
			modify:      func(c *ssh.Certificate) { c.ValidBefore = nowUnix - 60 },
			expectedErr: errCertExpired,
		}, {
			desc:        "valid after is past MaxInt64",
			ca:          edCA,
			modify:      func(c *ssh.Certificate) { c.ValidAfter = 1 << 63 },
			expectedErr: errCertNotYetValid,
		}, {
			desc:        "valid before is past MaxInt64",
			ca:          edCA,
			modify:      func(c *ssh.Certificate) { c.ValidBefore = 1 << 63 },
			expectedErr: errCertExpired,
		}, {
			desc:   "source-address critical option",
			ca:     edCA,
			modify: func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{sourceAddressExt: "127.0.0.1/32"} },
		}, {
			desc:   "extensions are not checked",
			ca:     edCA,
			modify: func(c *ssh.Certificate) { c.Extensions = map[string]string{"permit-pty": ""} },
		}, {
			desc:        "unsupported critical option",
			ca:          edCA,
			modify:      func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{forceCommandOption: "id"} },
			expectedErr: errUnsupportedForceCommand,
		}, {
			desc: "unsupported critical option is reported before expiry",
			ca:   edCA,
			modify: func(c *ssh.Certificate) {
				c.CriticalOptions = map[string]string{forceCommandOption: "id"}
				c.ValidBefore = nowUnix - 60
			},
			expectedErr: errUnsupportedForceCommand,
		}, {
			desc:        "key ID changed after signing",
			ca:          rsaCA,
			tamper:      func(c *ssh.Certificate) { c.KeyId = tamperedKeyID },
			expectedErr: errCertBadSignature,
		}, {
			desc:        "expiry extended after signing",
			ca:          edCA,
			tamper:      func(c *ssh.Certificate) { c.ValidBefore = ssh.CertTimeInfinity },
			expectedErr: errCertBadSignature,
		}, {
			desc:        "signature key swapped after signing",
			ca:          edCA,
			tamper:      func(c *ssh.Certificate) { c.SignatureKey = otherCA.PublicKey() },
			expectedErr: errCertBadSignature,
		}, {
			desc:        "security-key ECDSA CA, key ID changed after signing",
			ca:          skECNoTouchCA,
			tamper:      func(c *ssh.Certificate) { c.KeyId = tamperedKeyID },
			expectedErr: errCertBadSignature,
		}, {
			desc:        "security-key Ed25519 CA, key ID changed after signing",
			ca:          skEdNoTouchCA,
			tamper:      func(c *ssh.Certificate) { c.KeyId = tamperedKeyID },
			expectedErr: errCertBadSignature,
		}, {
			desc: "security-key CA, user-presence flag set after signing",
			ca:   skEdNoTouchCA,
			tamper: func(c *ssh.Certificate) {
				c.Signature.Rest = ssh.Marshal(struct {
					Flags   byte
					Counter uint32
				}{skUserPresent, 1})
			},
			expectedErr: errCertBadSignature,
		},
	}

	checker := &ssh.CertChecker{
		SupportedCriticalOptions: supportedCriticalOptions,
		Clock:                    func() time.Time { return now },
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			withoutPrincipals := newTestCert(t, tc.ca, now, nil, tc.modify, tc.tamper)
			withPrincipals := newTestCert(t, tc.ca, now, []string{testUser}, tc.modify, tc.tamper)

			ourErr := checkCert(testUser, withoutPrincipals, now)
			upstreamErr := checker.CheckCert(testUser, withPrincipals)

			require.Equal(t, errString(upstreamErr), errString(ourErr))
			require.Equal(t, tc.expectedErr, errString(ourErr))
		})
	}
}

// TestCheckCertSecurityKeyCAWithoutUserPresence checks that a certificate
// without principals from a security-key CA created with no-touch-required
// still verifies, as it did before x/crypto v0.59.0. A plain Verify requires
// the user-presence flag, so this needs verifySKSignatureWithoutUP.
func TestCheckCertSecurityKeyCAWithoutUserPresence(t *testing.T) {
	now := time.Now()
	for _, keyType := range []string{ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoSKED25519} {
		t.Run(keyType, func(t *testing.T) {
			cert := newTestCert(t, newSKSigner(t, keyType, 0), now, nil, nil, nil)

			require.Error(t, cert.SignatureKey.Verify(certBytesForSigning(cert), cert.Signature))
			require.NoError(t, checkCert(testUser, cert, now))
		})
	}
}

// TestCertBytesForSigningMatchesUpstream verifies certificates signed by
// upstream SignCert against certBytesForSigning. testhelper.SignCert uses the
// same hand-copied bytes for certificates without principals, so without this
// a mistake in the copy would pass every other test.
func TestCertBytesForSigningMatchesUpstream(t *testing.T) {
	rsaCA, _ := createCAKeyPair(t)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for desc, ca := range map[string]ssh.Signer{
		"rsa":     rsaCA,
		"ecdsa":   newSigner(t, ecdsaKey),
		"ed25519": newSigner(t, ed25519Key),
	} {
		t.Run(desc, func(t *testing.T) {
			cert := newTestCert(t, ca, time.Now(), []string{user}, func(c *ssh.Certificate) {
				c.Serial = 42
				c.CriticalOptions = map[string]string{"source-address": "127.0.0.1/32"}
				c.Extensions = map[string]string{"permit-pty": ""}
			}, nil)

			require.NoError(t, cert.SignatureKey.Verify(certBytesForSigning(cert), cert.Signature))
		})
	}
}

func TestCheckCertWithPrincipals(t *testing.T) {
	now := time.Now()
	ca, _ := createCAKeyPair(t)

	testCases := []struct {
		desc        string
		principals  []string
		tamper      func(*ssh.Certificate)
		expectedErr string
	}{
		{
			desc:       "principals include user",
			principals: []string{otherPrincipal, testUser},
		}, {
			desc:        "principals exclude user",
			principals:  []string{otherPrincipal},
			expectedErr: `ssh: principal "user" not in the set of valid principals for given certificate: ["other"]`,
		}, {
			desc:        "user added to principals after signing",
			principals:  []string{otherPrincipal},
			tamper:      func(c *ssh.Certificate) { c.ValidPrincipals = []string{testUser} },
			expectedErr: errCertBadSignature,
		}, {
			desc:        "principals removed after signing",
			principals:  []string{otherPrincipal},
			tamper:      func(c *ssh.Certificate) { c.ValidPrincipals = nil },
			expectedErr: errCertBadSignature,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			cert := newTestCert(t, ca, now, tc.principals, nil, tc.tamper)
			require.Equal(t, tc.expectedErr, errString(checkCert(testUser, cert, now)))
		})
	}
}
