// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func TestBootstrap(t *testing.T) {
	n, err := enrollment.Init(uint64(time.Now().Unix()))
	if err != nil {
		t.Fatal(err)
	}
	a, v := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	b := bootstrap{Pin: n.Pin, Admins: []string{a}, Viewers: map[string]string{v: identity.DeviceID{1}.String()}, DirectorySeed: n.Offline}
	b.Pin.OnlineMode = 1
	if _, _, err := b.authorize(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*bootstrap){
		"missing seed":     func(x *bootstrap) { x.DirectorySeed = nil },
		"wrong signer":     func(x *bootstrap) { x.DirectorySeed = make([]byte, 32) },
		"missing admins":   func(x *bootstrap) { x.Admins = nil },
		"duplicate admins": func(x *bootstrap) { x.Admins = []string{a, strings.ToUpper(a)} },
		"zero admin":       func(x *bootstrap) { x.Admins = []string{strings.Repeat("0", 64)} },
		"missing viewers":  func(x *bootstrap) { x.Viewers = nil },
		"invalid viewer":   func(x *bootstrap) { x.Viewers = map[string]string{v: "invalid"} },
		"missing voters":   func(x *bootstrap) { x.Pin.OnlineMode = 2 },
		"duplicate voters": func(x *bootstrap) { x.Pin.OnlineMode = 2; x.Voters = map[uint64]string{1: a, 2: v, 3: a} },
	} {
		t.Run(name, func(t *testing.T) {
			x := b
			change(&x)
			if _, _, err := x.authorize(); err == nil {
				t.Fatal("accepted invalid bootstrap")
			}
		})
	}
}
