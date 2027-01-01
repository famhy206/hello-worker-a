# ssh-audit algorithm policies

gitlab-sshd advertises a set of key exchanges, ciphers, MACs and host key
algorithms that is derived from the Go standard library, `golang.org/x/crypto`
and labkit. A dependency bump can quietly add or drop one of these, as happened
in [MR 1524](https://gitlab.com/gitlab-org/gitlab-shell/-/merge_requests/1524).
The unit tests in `internal/sshd/server_config_test.go` compare the running
configuration against the same helper that populates it, so they cannot catch
this class of change.

[`ssh-audit`](https://github.com/jtesta/ssh-audit) connects to a running
gitlab-sshd and reports exactly what it negotiates on the wire. We pin that
output as a policy file and check it in CI, so any change to the offered
algorithms has to be an explicit, reviewed update to the policy.

## Files

| File | Description |
| --- | --- |
| `run.sh` | Boots gitlab-sshd with a defaults-only config and runs ssh-audit against it (`check` or `make-policy`). |
| `keygen/` | Writes the throwaway host keys `run.sh` configures. |
| `gitlab-sshd.policy` | Golden algorithm snapshot for the default (non-FIPS) build. |
| `gitlab-sshd-fips.policy` | Golden algorithm snapshot for the FIPS build. |

The config used by `run.sh` deliberately leaves `ciphers`, `macs` and
`kex_algorithms` unset so the binary's compiled-in defaults are exercised — that
is where FIPS and non-FIPS builds differ and where a dependency-driven change
would show up.

## Running locally

```sh
make ssh-audit-test
```

This builds gitlab-sshd, downloads a pinned ssh-audit, and verifies the default
build against `gitlab-sshd.policy`. `python3` and Go 1.27 or later must be
available. The harness builds `keygen/` to make its throwaway RSA, ECDSA,
Ed25519 and ML-DSA host keys, because no CI image ships an `ssh-keygen` that
can make ML-DSA keys. Go 1.26 leaves ML-DSA out, so `keygen` fails there. So
does a FIPS build with `GOFIPS140=v1.0.0`; `FIPS_MODE=1` selects v1.26.0 by
default.

## Updating a policy after an intentional change

When you deliberately change the offered algorithms, regenerate the relevant
policy and commit it in the same change so reviewers see the diff.

Non-FIPS:

```sh
make ssh-audit-generate-policy
```

FIPS:

```sh
make ssh-audit-generate-policy FIPS_MODE=1 \
  SSH_AUDIT_POLICY=support/ssh-audit/gitlab-sshd-fips.policy
```

The FIPS algorithm set comes from labkit's `v2/fips/sshalgo` package
([labkit!608](https://gitlab.com/gitlab-org/labkit/-/merge_requests/608)). It
excludes ChaCha20-Poly1305 and the X25519 key exchanges. ML-KEM768/X25519 is
offered only on the Go Cryptographic Module, which `FIPS_MODE=1` builds with
`GOFIPS140=v1.26.0-cd900eea` unless the environment or toolchain selects another
version. CMVP certificate #5581 covers that snapshot, which ships with Go 1.26.12,
1.27.5 and later. In that mode x/crypto also drops finite-field Diffie-Hellman
and HMAC-SHA-1, so the snapshot lacks them.

When the policy already exists, regeneration updates only the algorithm lines
(host keys, key exchanges, ciphers, MACs) and leaves the name, comments and
`allow_*` settings intact, so re-running it is safe and idempotent. The
`host_key_sizes` line ssh-audit emits is not carried over: we do not pin host
key sizes because they describe the harness's throwaway keys rather than the
algorithm surface, and ssh-audit reported the RSA size as 0 against the old
boringcrypto FIPS build.

Review the regenerated diff carefully — the point of the check is that removing
an algorithm is a deliberate, visible decision.
