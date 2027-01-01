// Package depstest builds dependencies for tests.
package depstest

import (
	"testing"

	"github.com/stretchr/testify/require"

	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/config"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/deps"
)

// New builds dependencies from cfg and fails the test if construction fails.
func New(t testing.TB, cfg *config.Config) *deps.Deps {
	t.Helper()
	d, err := deps.New(cfg)
	require.NoError(t, err)
	return d
}
