// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The example has a dedicated, empty socket directory. Hide the rest of the
// profile (including the issuer and device credentials) before accepting reads.
func sandboxInventory(socket string) error {
	if err := unix.Unveil(filepath.Dir(socket), "rwc"); err != nil {
		return err
	}
	return unix.UnveilBlock()
}
