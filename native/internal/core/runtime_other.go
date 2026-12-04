//go:build !darwin

package core

import (
	"wmpfworkbench/internal/account"
	"wmpfworkbench/internal/app"
	"wmpfworkbench/internal/config"
	"wmpfworkbench/internal/hostruntime"
)

func newPlatformRuntime(p app.Paths, cfg *config.Store, account *account.Client) Runtime {
	return hostruntime.New(p, cfg, account)
}
