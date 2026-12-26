// SPDX-License-Identifier: Apache-2.0

package version

import "testing"

func TestVersionIsStampableVar(t *testing.T) {
	if Version == "" {
		t.Fatal("default Version must be non-empty")
	}
	orig := Version
	t.Cleanup(func() { Version = orig })
	Version = "v0.1.0-test"
	if Version != "v0.1.0-test" {
		t.Fatalf("Version = %q, want v0.1.0-test", Version)
	}
}
