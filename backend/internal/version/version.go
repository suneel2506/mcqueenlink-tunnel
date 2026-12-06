package version

import (
	"fmt"
	"runtime"
)

// These variables are populated at build time via:
// -ldflags "-X github.com/mcqueenlink/tunnel/backend/internal/version.Version=1.0.0 -X github.com/mcqueenlink/tunnel/backend/internal/version.GitCommit=... -X github.com/mcqueenlink/tunnel/backend/internal/version.BuildTime=..."
var (
	Version   = "1.0.0-phase10"
	GitCommit = "dev-local"
	BuildTime = "2026-12-05T00:00:00Z"
)

// Info represents structured build and runtime version metadata for MCQUEENLINK binaries.
type Info struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	GitCommit string `json:"gitCommit"`
	BuildTime string `json:"buildTime"`
	GoVersion string `json:"goVersion"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// Get returns structured version metadata for the given binary component name.
func Get(component string) Info {
	return Info{
		Component: component,
		Version:   Version,
		GitCommit: GitCommit,
		BuildTime: BuildTime,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

// Summary returns a single-line human-readable version string for CLI -version output.
func Summary(component string) string {
	info := Get(component)
	return fmt.Sprintf("%s version %s (commit=%s built=%s go=%s %s/%s)",
		info.Component, info.Version, info.GitCommit, info.BuildTime, info.GoVersion, info.OS, info.Arch)
}
