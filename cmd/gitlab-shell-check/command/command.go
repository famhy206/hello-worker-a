// Package command provides functionality for executing commands
package command

import (
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/command"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/command/healthcheck"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/command/readwriter"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/command/shared/disallowedcommand"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/config"
	"gitlab.com/gitlab-org/gitlab-shell/v14/internal/deps"
)

// New creates a new command based on the provided configuration and readWriter
func New(config *config.Config, d *deps.Deps, readWriter *readwriter.ReadWriter) (command.Command, error) {
	if cmd := build(config, d, readWriter); cmd != nil {
		return cmd, nil
	}

	return nil, disallowedcommand.Error
}

func build(config *config.Config, d *deps.Deps, readWriter *readwriter.ReadWriter) command.Command {
	return &healthcheck.Command{Config: config, Deps: d, ReadWriter: readWriter}
}
