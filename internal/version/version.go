// Package version names the running build.
package version

import "runtime/debug"

// release is set with -ldflags by builds that have no repository, such as the
// container image.
var release string

// String returns the release, or the source revision embedded by the Go
// toolchain.
func String() string {
	if release != "" {
		return release
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision, dirty := "", ""
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value[:min(12, len(setting.Value))]
		case "vcs.modified":
			if setting.Value == "true" {
				dirty = "+modified"
			}
		}
	}
	if revision != "" {
		return revision + dirty
	}
	return info.Main.Version
}
