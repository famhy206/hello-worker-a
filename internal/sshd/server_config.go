// Package sshd implements functionality related to SSH server configuration and handling
package sshd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.com/gitlab-org/gitlab-shell/v14/client"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/command/commandargs"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/config"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/gitlabnet/authorizedcerts"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/gitlabnet/authorizedkeys"

	"gitlab.com/gitlab-org/labkit/v2/fips"
	"gitlab.com/gitlab-org/labkit/v2/fips/sshalgo"
	"gitlab.com/gitlab-org/labkit/v2/log"
)

const (
	certPermUsername      = "username"
	certPermNamespace     = "namespace"
	certPermCAFingerprint = "ca-fingerprint"
	certPermIdentity      = "certificate-identity"
	certPermTrustSource   = "certificate-trust-source"
	tooManyRequestsBanner = "GitLab: Too many SSH certificate authentication attempts. Try again later.\n"
	keyLookupFailedBanner = "GitLab: The SSH key could not be checked. Please try again later.\n"
)

type serverConfig struct {
	cfg                   *config.Config
	hostKeys              []ssh.Signer
	hostKeyToCertMap      map[string]*ssh.Certificate
	trustedUserCAKeySet   map[string]struct{}
	publicKeyAlgorithms   []string
	authorizedKeysClient  *authorizedkeys.Client
	authorizedCertsClient *authorizedcerts.Client
}

func parseHostKeys(keyFiles []string) []ssh.Signer {
	var hostKeys []ssh.Signer

	for _, filename := range keyFiles {
		keyRaw, err := os.ReadFile(filepath.Clean(filename))
		if err != nil {
			slog.Default().Error("Failed to read host key", slog.String("filename", filename), log.ErrorMessage(err.Error()))
			continue
		}
		key, err := ssh.ParsePrivateKey(keyRaw)
		if err != nil {
			slog.Default().Error("Failed to parse host key", slog.String("filename", filename), log.ErrorMessage(err.Error()))
			continue
		}

		hostKeys = append(hostKeys, key)
	}

	return hostKeys
}

// restrictFIPSHostKeys narrows each host key to the signature algorithms a FIPS
// server may offer. x/crypto advertises ssh-rsa for an RSA host key, but the
// module refuses SHA-1 signatures, so a client that only offers ssh-rsa would
// negotiate it and then lose the connection. With ssh-rsa removed, that client
// gets a clear "no matching host key type" error instead. Keys with no approved
// algorithm, such as security-key host keys, are skipped.
func restrictFIPSHostKeys(hostKeys []ssh.Signer) []ssh.Signer {
	restricted := make([]ssh.Signer, 0, len(hostKeys))
	for _, key := range hostKeys {
		signer, err := sshalgo.HostKeySigner(key)
		if err != nil {
			slog.Default().Error("Failed to use host key in FIPS mode",
				slog.String("ssh_key_type", key.PublicKey().Type()), log.ErrorMessage(err.Error()))
			continue
		}

		restricted = append(restricted, signer)
	}

	return restricted
}

func parseHostCerts(hostKeys []ssh.Signer, certFiles []string) map[string]*ssh.Certificate {
	keyToCertMap := map[string]*ssh.Certificate{}
	hostKeyIndex := make(map[string]int)

	for index, hostKey := range hostKeys {
		hostKeyIndex[string(hostKey.PublicKey().Marshal())] = index
	}

	for _, filename := range certFiles {
		keyRaw, err := os.ReadFile(filepath.Clean(filename))
		ctx := context.Background()
		ctx = log.WithLogger(ctx, slog.Default().With(slog.String("filename", filename)))
		if err != nil {
			log.FromContext(ctx).ErrorContext(ctx, "failed to read host certificate", log.ErrorMessage(err.Error()))
			continue
		}
		publicKey, _, _, _, err := ssh.ParseAuthorizedKey(keyRaw)
		if err != nil {
			log.FromContext(ctx).ErrorContext(ctx, "failed to parse host certificate", log.ErrorMessage(err.Error()))
			continue
		}

		cert, ok := publicKey.(*ssh.Certificate)
		if !ok {
			log.FromContext(ctx).ErrorContext(ctx, "failed to decode host certificate")
			continue
		}

		hostRawKey := string(cert.Key.Marshal())
		index, found := hostKeyIndex[hostRawKey]
		if found {
			keyToCertMap[hostRawKey] = cert

			certSigner, err := ssh.NewCertSigner(cert, hostKeys[index])
			if err != nil {
				log.FromContext(ctx).ErrorContext(ctx, "the host certificate doesn't match the host private key", log.ErrorMessage(err.Error()))
				continue
			}

			hostKeys[index] = certSigner
		} else {
			log.FromContext(ctx).ErrorContext(ctx, "no matching private key for certificate")
		}
	}

	return keyToCertMap
}

// parseTrustedUserCAKeys loads trusted user CA public key files.
// Unlike parseHostKeys, this fails on any error because trusted CA keys are a
// security trust boundary: a partially loaded set could silently authenticate
// the wrong users or fail to authenticate expected users.
func parseTrustedUserCAKeys(caKeyFiles []string) (map[string]struct{}, error) {
	result := make(map[string]struct{})

	for _, filename := range caKeyFiles {
		keyRaw, err := os.ReadFile(filepath.Clean(filename))
		if err != nil {
			return nil, fmt.Errorf("failed to read trusted user CA key file %q: %w", filename, err)
		}

		rest := keyRaw
		keysFromFile := 0
		for len(rest) > 0 {
			publicKey, _, _, remaining, err := ssh.ParseAuthorizedKey(rest)
			if err != nil {
				return nil, fmt.Errorf("failed to parse trusted user CA key in file %q after %d valid key(s): %w", filename, keysFromFile, err)
			}
			result[string(publicKey.Marshal())] = struct{}{}
			keysFromFile++
			rest = remaining
		}
	}

	return result, nil
}

func newServerConfig(cfg *config.Config) (*serverConfig, error) {
	authorizedKeysClient, err := authorizedkeys.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize authorized keys client: %w", err)
	}

	authorizedCertsClient, err := authorizedcerts.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize authorized certs client: %w", err)
	}

	hostKeys := parseHostKeys(cfg.Server.HostKeyFiles)
	if len(hostKeys) == 0 {
		return nil, fmt.Errorf("no host keys could be loaded, aborting")
	}

	hostKeyToCertMap := parseHostCerts(hostKeys, cfg.Server.HostCertFiles)

	if fips.Enabled() {
		hostKeys = restrictFIPSHostKeys(hostKeys)
		if len(hostKeys) == 0 {
			return nil, fmt.Errorf("no host keys could be loaded in FIPS mode, aborting")
		}
	}

	publicKeyAlgorithms, err := filterPublicKeyAlgorithms(cfg.Server.PublicKeyAlgorithms)
	if err != nil {
		return nil, err
	}

	if err = validateAlgorithmLists(cfg.Server); err != nil {
		return nil, err
	}

	trustedUserCAKeySet, err := parseTrustedUserCAKeys(cfg.Server.TrustedUserCAKeys)
	if err != nil {
		return nil, fmt.Errorf("failed to load trusted user CA keys: %w", err)
	}
	if len(cfg.Server.TrustedUserCAKeys) > 0 && len(trustedUserCAKeySet) == 0 {
		return nil, fmt.Errorf("trusted_user_ca_keys configured but no valid CA keys were loaded, aborting")
	}
	if len(trustedUserCAKeySet) > 0 {
		slog.Default().Info("Loaded trusted user CA keys for instance-level SSH certificates",
			slog.Int("count", len(trustedUserCAKeySet)))
	}

	return &serverConfig{
		cfg:                   cfg,
		authorizedKeysClient:  authorizedKeysClient,
		authorizedCertsClient: authorizedCertsClient,
		hostKeys:              hostKeys,
		hostKeyToCertMap:      hostKeyToCertMap,
		trustedUserCAKeySet:   trustedUserCAKeySet,
		publicKeyAlgorithms:   publicKeyAlgorithms,
	}, nil
}

func (s *serverConfig) isLocallyTrustedCA(signingKey ssh.PublicKey) bool {
	_, ok := s.trustedUserCAKeySet[string(signingKey.Marshal())]
	return ok
}

var (
	validKeyIDPattern       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,253}[a-zA-Z0-9]$`)
	consecutiveSpecialChars = regexp.MustCompile(`[._-]{2,}`)
)

// validateKeyID checks that the certificate KeyId conforms to GitLab's username
// rules, since it is used directly as the username in API calls and logging.
func validateKeyID(keyID string) error {
	if keyID == "" {
		return fmt.Errorf("certificate has empty KeyId")
	}
	if len(keyID) < 2 || len(keyID) > 255 {
		return fmt.Errorf("certificate KeyId length %d is outside valid range [2, 255]", len(keyID))
	}
	if !validKeyIDPattern.MatchString(keyID) {
		return fmt.Errorf("certificate KeyId does not match GitLab username format")
	}
	if consecutiveSpecialChars.MatchString(keyID) {
		return fmt.Errorf("certificate KeyId contains consecutive special characters")
	}
	return nil
}

func (s *serverConfig) handleUserKey(ctx context.Context, user string, key ssh.PublicKey) (*ssh.Permissions, error) {
	if user != s.cfg.User {
		return nil, fmt.Errorf("unknown user")
	}
	res, err := s.authorizedKeysClient.GetByKey(ctx, base64.RawStdEncoding.EncodeToString(key.Marshal()))
	if err != nil {
		// A server-side lookup failure (a transport error, a 5xx after the
		// retries, or the public-key deadline) must not look like an unknown
		// key to the client: tell them the key could not be checked, as the
		// certificate path does for a rate-limited lookup. A non-system
		// error (e.g. a 404 for an unknown key) keeps today's answer.
		// BannerError unwraps to the APIError, so the connection SLI still
		// records this as a server-side failure.
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.System {
			log.FromContext(ctx).WarnContext(ctx, "SSH key lookup failed", log.ErrorMessage(err.Error()))

			return nil, &ssh.BannerError{Err: err, Message: keyLookupFailedBanner}
		}

		return nil, err
	}

	return &ssh.Permissions{
		// Record the public key used for authentication.
		Extensions: map[string]string{
			"key-id": strconv.FormatInt(res.ID, 10),
		},
	}, nil
}

// buildCertPermissions constructs ssh.Permissions for an authenticated certificate.
// It propagates cert.CriticalOptions so that crypto/ssh can enforce restrictions
// such as source-address, and rejects connections with unknown critical options.
func buildCertPermissions(cert *ssh.Certificate, extensions map[string]string) *ssh.Permissions {
	return &ssh.Permissions{
		CriticalOptions: cert.CriticalOptions,
		Extensions:      extensions,
	}
}

// validateInstanceKeyID applies the KeyId format rules that an instance-wide
// grant requires, and logs the rejection. Both a locally trusted CA and an
// instance-scoped API response resolve KeyId directly to a username, so they
// hold it to the same standard.
func validateInstanceKeyID(ctx context.Context, keyID string) error {
	if err := validateKeyID(keyID); err != nil {
		log.FromContext(ctx).WarnContext(ctx, "instance-level certificate rejected: invalid KeyId",
			log.ErrorMessage(err.Error()))
		return fmt.Errorf("handleUserCertificate: %w", err)
	}

	return nil
}

type certificateGrantParams struct {
	caFingerprint string
	trustSource   string
	username      string
	namespace     string
	message       string
}

// grantCertificate logs an authorized certificate and builds its permissions.
// An empty namespace means instance-wide access: no namespace key is set, which
// is what downstream reads as an unrestricted grant.
func grantCertificate(ctx context.Context, cert *ssh.Certificate, params certificateGrantParams) *ssh.Permissions {
	extensions := map[string]string{
		certPermUsername:      params.username,
		certPermCAFingerprint: params.caFingerprint,
		certPermIdentity:      cert.KeyId,
		certPermTrustSource:   params.trustSource,
	}

	scope := "instance"
	if params.namespace != "" {
		scope = "group"
		extensions[certPermNamespace] = params.namespace
		ctx = log.AppendFields(ctx, slog.String("certificate_namespace", params.namespace))
	}

	ctx = log.AppendFields(ctx, slog.String("certificate_scope", scope))
	log.FromContext(ctx).InfoContext(ctx, params.message)

	if addr, ok := cert.CriticalOptions["source-address"]; ok {
		log.FromContext(ctx).InfoContext(ctx, "certificate authorized with source-address restriction",
			slog.String("source_address", addr))
	}

	return buildCertPermissions(cert, extensions)
}

// maxKeyLookups caps public key checks per connection, and so the internal API
// lookups they make. Since v0.59.0, x/crypto doesn't count the first
// MaxAuthTries rejected public key queries as failures, so one connection
// could otherwise make 12 lookups with the default of 6. Capping
// here instead of lowering MaxAuthTries keeps 6 tries for clients that sign
// each key without asking first, such as Paramiko.
const maxKeyLookups = 6

var errTooManyKeyLookups = errors.New("too many public key lookups")

// source-address is enforced later by crypto/ssh's serverAuthenticate from the
// permissions we propagate, so it must be accepted here. CertChecker.Authenticate
// adds it implicitly, but we call CheckCert directly, so we list it ourselves.
var supportedCriticalOptions = []string{"source-address"}

// checkCert validates a user certificate. A certificate with principals goes
// through CheckCert unchanged. Since x/crypto v0.59.0, CheckCert also rejects a
// certificate with no principals. gitlab-sshd has always accepted those for any
// user, and the docs tell users to sign without -n, so we run the same checks
// ourselves and skip only the principal check.
//
// The checks below are mostly copied from upstream CheckCert:
// https://github.com/golang/crypto/blob/v0.60.0/ssh/certs.go#L423-L468
// TestCheckCertTracksUpstream fails when that code changes, and
// TestCheckCertMatchesUpstream compares the results of both. This copy can go
// once upstream lets callers replace the principal check:
// https://github.com/golang/go/issues/83885
func checkCert(user string, cert *ssh.Certificate, now time.Time) error {
	if len(cert.ValidPrincipals) > 0 {
		checker := &ssh.CertChecker{
			SupportedCriticalOptions: supportedCriticalOptions,
			Clock:                    func() time.Time { return now },
		}
		return checker.CheckCert(user, cert)
	}

	for opt := range cert.CriticalOptions {
		if !slices.Contains(supportedCriticalOptions, opt) {
			return fmt.Errorf("ssh: unsupported critical option %q in certificate", opt)
		}
	}

	// The int64 conversions mirror CheckCert: values past MaxInt64 turn negative
	// and are rejected below.
	unixNow := now.Unix()
	//nolint:gosec // G115: overflow is checked by after < 0
	if after := int64(cert.ValidAfter); after < 0 || unixNow < after {
		return fmt.Errorf("ssh: cert is not yet valid")
	}
	//nolint:gosec // G115: overflow is checked by before < 0
	if before := int64(cert.ValidBefore); cert.ValidBefore != uint64(ssh.CertTimeInfinity) && (unixNow >= before || before < 0) {
		return fmt.Errorf("ssh: cert has expired")
	}

	if err := verifyCertSignature(cert); err != nil {
		return fmt.Errorf("ssh: certificate signature does not verify")
	}

	return nil
}

// certBytesForSigning mirrors the unexported Certificate.bytesForSigning in
// x/crypto: the wire format without the trailing signature.
func certBytesForSigning(cert *ssh.Certificate) []byte {
	c := *cert
	c.Signature = nil
	out := c.Marshal()
	// Drop the trailing signature length.
	return out[:len(out)-4]
}

// handleUserCertificate does the checks in x/crypto's CertChecker.Authenticate:
// the certificate type, the CA, and checkCert with source-address allowed.
// TestCheckCertTracksUpstream fails when Authenticate changes upstream.
func (s *serverConfig) handleUserCertificate(ctx context.Context, user, remoteAddr string, cert *ssh.Certificate) (*ssh.Permissions, error) {
	caFingerprint := ssh.FingerprintSHA256(cert.SignatureKey)

	// Enrich context early so all rejection paths include audit-relevant fields.
	ctx = log.AppendFields(ctx,
		slog.String("ssh_user", user),
		slog.String("public_key_fingerprint", ssh.FingerprintSHA256(cert)),
		slog.String("signing_ca_fingerprint", caFingerprint),
		slog.String("certificate_identity", cert.KeyId),
	)

	if cert.CertType != ssh.UserCert {
		log.FromContext(ctx).WarnContext(ctx, "certificate rejected: not a user certificate",
			slog.Int("cert_type", int(cert.CertType)))
		return nil, fmt.Errorf("handleUserCertificate: cert has type %d", cert.CertType)
	}

	if err := checkCert(user, cert, time.Now()); err != nil {
		log.FromContext(ctx).WarnContext(ctx, "certificate rejected: validity check failed",
			log.ErrorMessage(err.Error()))
		return nil, err
	}

	if s.isLocallyTrustedCA(cert.SignatureKey) {
		if err := validateInstanceKeyID(ctx, cert.KeyId); err != nil {
			return nil, err
		}

		ctx = log.AppendFields(ctx, slog.String("certificate_username", cert.KeyId))

		return grantCertificate(ctx, cert, certificateGrantParams{
			caFingerprint: caFingerprint,
			trustSource:   commandargs.CertificateTrustSourceFile,
			username:      cert.KeyId,
			message:       "user certificate is signed by a locally trusted CA (instance-level)",
		}), nil
	}

	return s.resolveCertificateViaAPI(ctx, cert, caFingerprint, remoteAddr)
}

// resolveCertificateViaAPI authenticates a certificate whose signing CA is not
// locally trusted, by asking the Rails API to resolve the CA fingerprint. The
// response identifies whether the match was instance-scoped, which grants
// instance-wide access, or group-scoped, which restricts access to a namespace.
func (s *serverConfig) resolveCertificateViaAPI(ctx context.Context, cert *ssh.Certificate, caFingerprint, remoteAddr string) (*ssh.Permissions, error) {
	res, err := s.authorizedCertsClient.GetByKey(ctx, cert.KeyId, strings.TrimPrefix(caFingerprint, "SHA256:"), remoteAddr)
	if err != nil {
		if authorizedcerts.IsRateLimited(err) {
			log.FromContext(ctx).WarnContext(ctx, "certificate lookup rate limited by internal API", log.ErrorMessage(err.Error()))

			return nil, &ssh.BannerError{Err: err, Message: tooManyRequestsBanner}
		}

		log.FromContext(ctx).WarnContext(ctx, "user certificate is not signed by a trusted key", log.ErrorMessage(err.Error()))

		return nil, err
	}

	if res.Username == "" {
		log.FromContext(ctx).WarnContext(ctx, "certificate rejected: response has no username")
		return nil, fmt.Errorf("handleUserCertificate: response missing username")
	}

	ctx = log.AppendFields(ctx, slog.String("certificate_username", res.Username))

	if res.Instance {
		// Rails never sets a namespace on an instance-scoped match, so one
		// here means the response is inconsistent; reject it rather than
		// guess which scope was intended.
		if res.Namespace != "" {
			log.FromContext(ctx).WarnContext(ctx, "certificate rejected: instance-scoped response has a namespace")
			return nil, fmt.Errorf("handleUserCertificate: instance-scoped response has unexpected namespace")
		}

		// Instance-level CAs grant the same instance-wide trust as locally
		// trusted ones, so hold their KeyId to the same standard. This runs
		// after the API call, not before it, because the rule applies
		// only to instance-scoped results and the scope is not known until the
		// response arrives; group-level resolution does accept an email
		// identifier, which validateKeyID's pattern rejects. No permissions
		// have been granted yet, so a malformed KeyId never reaches a session.
		if err := validateInstanceKeyID(ctx, cert.KeyId); err != nil {
			return nil, err
		}

		return grantCertificate(ctx, cert, certificateGrantParams{
			caFingerprint: caFingerprint,
			trustSource:   commandargs.CertificateTrustSourceInstance,
			username:      res.Username,
			message:       "user certificate is signed by a trusted key (instance-level)",
		}), nil
	}

	// A group-scoped match without a namespace would be indistinguishable from
	// an instance-scoped one downstream, so fail closed rather than widening
	// the grant to the whole instance.
	if res.Namespace == "" {
		log.FromContext(ctx).WarnContext(ctx, "certificate rejected: group-scoped response has no namespace")
		return nil, fmt.Errorf("handleUserCertificate: group-scoped response missing namespace")
	}

	return grantCertificate(ctx, cert, certificateGrantParams{
		caFingerprint: caFingerprint,
		trustSource:   commandargs.CertificateTrustSourceGroup,
		username:      res.Username,
		namespace:     res.Namespace,
		message:       "user certificate is signed by a trusted key (group-level)",
	}), nil
}

// publicKeyCallback returns the SSH PublicKeyCallback. It authenticates the key
// (or certificate) against the internal API and reports the outcome to the
// connection's outcome (if non-nil) so the connection-level SLI can be emitted.
func (s *serverConfig) publicKeyCallback(parentCtx context.Context, outcome *connOutcome) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
	// get runs once per connection, and x/crypto calls the callback from a
	// single auth loop, so this counts per connection and needs no lock.
	lookups := 0

	return func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if lookups >= maxKeyLookups {
			log.FromContext(parentCtx).WarnContext(parentCtx, "public key authentication rejected: too many keys offered",
				slog.Int("max_key_lookups", maxKeyLookups))
			if outcome != nil {
				outcome.observeAuth(errTooManyKeyLookups)
			}

			return nil, errTooManyKeyLookups
		}
		lookups++

		ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
		defer cancel()
		log.FromContext(ctx).InfoContext(ctx, "public key authentication", slog.String("ssh_key_type", key.Type()))

		var perms *ssh.Permissions
		var err error
		if cert, ok := key.(*ssh.Certificate); ok {
			perms, err = s.handleUserCertificate(ctx, conn.User(), conn.RemoteAddr().String(), cert)
		} else {
			perms, err = s.handleUserKey(ctx, conn.User(), key)
		}

		if outcome != nil {
			outcome.observeAuth(err)
		}

		return perms, err
	}
}

func (s *serverConfig) get(parentCtx context.Context, outcome *connOutcome) *ssh.ServerConfig {
	var gssapiWithMICConfig *ssh.GSSAPIWithMICConfig
	if s.cfg.Server.GSSAPI.Enabled {
		gssAPIServer, _ := NewGSSAPIServer(&s.cfg.Server.GSSAPI)

		if gssAPIServer != nil {
			gssapiWithMICConfig = &ssh.GSSAPIWithMICConfig{
				AllowLogin: func(conn ssh.ConnMetadata, srcName string) (*ssh.Permissions, error) {
					// GSSAPI auth is a genuine auth attempt; record it via
					// observeAuth so it counts toward the connection SLI
					// consistently with public-key auth. GSSAPI makes no internal
					// API call, so a failure here is always client-side; on success
					// observeAuth(nil) also clears any server-side error left by an
					// earlier public-key attempt, since the connection ultimately
					// authenticated.
					var perms *ssh.Permissions
					var err error
					if conn.User() == s.cfg.User {
						perms = &ssh.Permissions{
							// Record the Kerberos principal used for authentication.
							Extensions: map[string]string{
								"krb5principal": srcName,
							},
						}
					} else {
						err = fmt.Errorf("unknown user")
					}

					if outcome != nil {
						outcome.observeAuth(err)
					}

					return perms, err
				},
				Server: gssAPIServer,
			}
		}
	}

	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback:   s.publicKeyCallback(parentCtx, outcome),
		GSSAPIWithMICConfig: gssapiWithMICConfig,
		ServerVersion:       "SSH-2.0-GitLab-SSHD",
	}

	// Only set this for FIPS because by default to preserve backwards compatibility
	// for previous versions that support both secure and insecure defaults.
	if fips.Enabled() {
		// labkit's sshalgo drops the algorithms that are not FIPS-approved, such
		// as ChaCha20-Poly1305 and the X25519 key exchanges.
		//
		// Right now we use sshalgo.DefaultAlgorithms() instead of sshalgo.SupportedAlgorithms()
		// to preserve backwards compatibility with clients that are not configured properly.
		// As of labkit v2, DefaultAlgorithms() returns a populated, FIPS-filtered
		// pubkey-auth set (v1 left it empty, so the policy never applied), which
		// drops the SHA-1 ssh-rsa and ssh-dss signature algorithms. Admins can
		// further lock down these algorithms by setting `public_key_algorithms`.
		algorithms := sshalgo.DefaultAlgorithms()
		sshCfg.PublicKeyAuthAlgorithms = algorithms.PublicKeyAuths
		sshCfg.Ciphers = algorithms.Ciphers
		sshCfg.KeyExchanges = algorithms.KeyExchanges
		sshCfg.MACs = algorithms.MACs
	}

	s.configureMACs(sshCfg)
	s.configureKeyExchanges(sshCfg)
	s.configureCiphers(sshCfg)
	s.configurePublicKeyAlgorithms(sshCfg)

	for _, key := range s.hostKeys {
		sshCfg.AddHostKey(key)
	}

	sshCfg.SetDefaults()

	return sshCfg
}

// filterPublicKeyAlgorithms checks public_key_algorithms at startup and returns
// the list the server applies. Since v0.59.0, x/crypto's NewServerConn drops
// names it does not support and fails only when none is left, which would fail
// every connection. Refuse to start in that case, and otherwise warn about each
// dropped name and leave it out, as validateAlgorithmLists does. A name this
// build lacks, such as ML-DSA on Go 1.26 or with GOFIPS140=v1.0.0, or ssh-dss
// since v0.60.0, then only logs a warning. Leaving the names out matters for
// ssh-rsa under FIPS, which x/crypto would keep.
func filterPublicKeyAlgorithms(algorithms []string) ([]string, error) {
	if len(algorithms) == 0 {
		return nil, nil
	}

	available := availablePublicKeyAlgorithms()
	dropped := unsupportedAlgorithms(algorithms, available)

	if len(dropped) == len(algorithms) {
		return nil, fmt.Errorf("every configured algorithm was rejected%s, so every connection would fail: public_key_algorithms (rejected: %s; available: %s)",
			fipsHint(), quoteList(dropped), quoteList(available))
	}

	warnDroppedAlgorithms("public_key_algorithms", "public key authentication algorithm", dropped)

	return slices.DeleteFunc(slices.Clone(algorithms), func(algo string) bool {
		return slices.Contains(dropped, algo)
	}), nil
}

// availablePublicKeyAlgorithms returns the public key algorithms gitlab-sshd
// accepts in public_key_algorithms. Under FIPS it leaves out x/crypto's
// insecure list, which is only ssh-rsa: x/crypto still accepts it, but the
// module refuses its SHA-1 signatures, so every RSA login would fail.
// Security-key algorithms stay available when an admin lists them, since the
// server only verifies their signatures, and does so inside the module.
func availablePublicKeyAlgorithms() []string {
	supported := ssh.SupportedAlgorithms().PublicKeyAuths
	if fips.Enabled() {
		return supported
	}

	return slices.Concat(supported, ssh.InsecureAlgorithms().PublicKeyAuths)
}

// configurePublicKeyAlgorithms applies the list filterPublicKeyAlgorithms
// returned at startup. x/crypto clones it for each connection, so it can be
// shared.
func (s *serverConfig) configurePublicKeyAlgorithms(sshCfg *ssh.ServerConfig) {
	if len(s.publicKeyAlgorithms) > 0 {
		sshCfg.PublicKeyAuthAlgorithms = s.publicKeyAlgorithms
	}
}

// validateAlgorithmLists checks kex_algorithms, ciphers and macs at startup.
// x/crypto's SetDefaults silently drops names it does not know, and when a list ends
// up empty it restores the full default list on the next call, so a hardening list
// whose every entry was dropped would widen the server beyond its defaults instead of
// narrowing it. Running SetDefaults on a probe asks x/crypto itself which names it
// accepts, aliases included. Only that widening case (every configured name for a
// setting rejected) is fatal; a partially recognized list is narrower than the
// defaults, which is what the admin intended, so each dropped name is only warned.
func validateAlgorithmLists(server config.ServerConfig) error {
	probe := ssh.Config{
		KeyExchanges: server.KexAlgorithms,
		Ciphers:      server.Ciphers,
		MACs:         server.MACs,
	}
	probe.SetDefaults()

	// A probe with no configured names reports the names x/crypto accepts for each
	// setting. It is FIPS-filtered automatically under FIPS, so it lists valid names.
	defaults := ssh.Config{}
	defaults.SetDefaults()

	lists := []struct {
		setting    string
		noun       string
		configured []string
		accepted   []string
		available  []string
	}{
		{"kex_algorithms", "key exchange algorithm", server.KexAlgorithms, probe.KeyExchanges, defaults.KeyExchanges},
		{"ciphers", "cipher", server.Ciphers, probe.Ciphers, defaults.Ciphers},
		{"macs", "MAC algorithm", server.MACs, probe.MACs, defaults.MACs},
	}

	var widened []string
	for _, list := range lists {
		dropped := unsupportedAlgorithms(list.configured, list.accepted)
		if len(dropped) == 0 {
			continue
		}

		// Every configured name was rejected: the setting would fall back to the full
		// defaults and widen the server. Collect every setting rather than returning on
		// the first, so the admin can fix all the lists in one go.
		if len(list.accepted) == 0 {
			widened = append(widened, fmt.Sprintf("%s (rejected: %s; available: %s)",
				list.setting, quoteList(dropped), quoteList(list.available)))
			continue
		}

		// Some names survived, so the server is narrower than the defaults — what the
		// admin intended. Warn per dropped name instead of refusing to start.
		warnDroppedAlgorithms(list.setting, list.noun, dropped)
	}

	if len(widened) > 0 {
		return fmt.Errorf("every configured algorithm was rejected%s, which would restore the full defaults: %s",
			fipsHint(), strings.Join(widened, "; "))
	}

	return nil
}

// fipsHint returns a note to append to algorithm-rejection messages when FIPS mode is
// enabled, where x/crypto only registers FIPS-approved algorithms.
func fipsHint() string {
	if fips.Enabled() {
		return " (not available in FIPS mode)"
	}

	return ""
}

// quoteList renders names as a comma-separated list of quoted strings.
func quoteList(names []string) string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = fmt.Sprintf("%q", name)
	}

	return strings.Join(quoted, ", ")
}

// unsupportedAlgorithms returns the configured names missing from accepted, i.e. the
// ones x/crypto dropped when SetDefaults ran on the probe.
func unsupportedAlgorithms(configured, accepted []string) []string {
	var dropped []string
	for _, algo := range configured {
		if !slices.Contains(accepted, algo) {
			dropped = append(dropped, algo)
		}
	}

	return dropped
}

// warnDroppedAlgorithms logs one warning per dropped name for a setting that still
// keeps at least one accepted algorithm.
func warnDroppedAlgorithms(setting, noun string, dropped []string) {
	for _, algo := range dropped {
		slog.Default().Warn(
			fmt.Sprintf("ignoring unsupported %s%s", noun, fipsHint()),
			slog.String("setting", setting),
			slog.String("algorithm", algo),
		)
	}
}

func (s *serverConfig) configureCiphers(sshCfg *ssh.ServerConfig) {
	if len(s.cfg.Server.Ciphers) > 0 {
		sshCfg.Ciphers = s.cfg.Server.Ciphers
	}
}

func (s *serverConfig) configureKeyExchanges(sshCfg *ssh.ServerConfig) {
	if len(s.cfg.Server.KexAlgorithms) > 0 {
		sshCfg.KeyExchanges = s.cfg.Server.KexAlgorithms
	}
}

func (s *serverConfig) configureMACs(sshCfg *ssh.ServerConfig) {
	if len(s.cfg.Server.MACs) > 0 {
		sshCfg.MACs = s.cfg.Server.MACs
	}
}
