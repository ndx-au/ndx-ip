// SPDX-License-Identifier: Apache-2.0

//go:build !openbsd

package runtime

func sandboxInventory(string) error { return nil }
