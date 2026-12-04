//go:build darwin

package core

import (
	"wmpfworkbench/internal/account"
	"wmpfworkbench/internal/app"
	"wmpfworkbench/internal/config"
	"wmpfworkbench/internal/darwin"
)

func newPlatformRuntime(_ app.Paths, _ *config.Store, _ *account.Client) Runtime {
	return darwin.NewRuntime()
}
