// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"reflect"
	"slices"
)

func (a Scope) Contains(b Scope) bool {
	if !valid(reflect.ValueOf(a)) || !valid(reflect.ValueOf(b)) || a.Audience != b.Audience || a.Resource != b.Resource || a.Consequence < b.Consequence || a.Locality < b.Locality || a.Hops < b.Hops {
		return false
	}
	for _, verb := range b.Actions {
		if !slices.Contains(a.Actions, verb) {
			return false
		}
	}
	return true
}
