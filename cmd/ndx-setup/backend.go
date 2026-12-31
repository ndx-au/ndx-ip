// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/ndx-au/ndx-ip/setup/provision"
	"github.com/ndx-au/ndx-ip/setup/runtime"
)

type backend struct {
	dir     string
	manager *provision.Manager

	services   sync.Mutex
	mu         sync.Mutex
	report     runtime.Report
	generation uint64
}

type state struct {
	Profile   provision.State `json:"profile"`
	Host      string          `json:"host"`
	Addresses []string        `json:"addresses"`
	Dir       string          `json:"dir"`
	Runtime   runtime.Report  `json:"runtime"`
}

func (b *backend) State() any {
	p := b.manager.Status()
	// The owner must obtain this value from the intended reader.
	if p.Role == "owner" {
		p.Code = ""
	}
	host, _ := os.Hostname()
	s := state{Profile: p, Dir: b.dir, Host: host}
	if p.Phase == "ready" {
		s.Addresses = provision.Addresses()
	}
	if p.Phase == "active" || p.Phase == "revoked" {
		s.Runtime = runtime.Preview(b.dir, p.Role)
		// The reader may receive new signed state asynchronously. A previous
		// probe says nothing about the service at that generation.
		b.mu.Lock()
		if p.Generation == b.generation && (p.Phase == "revoked" || p.Expires > uint64(time.Now().Unix()) && s.Runtime.Installed == b.report.Installed && s.Runtime.Staged == b.report.Staged) {
			s.Runtime = b.report
		}
		b.mu.Unlock()
	}
	return s
}

func (b *backend) Do(ctx context.Context, action string, data json.RawMessage) error {
	var in provision.Input
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return errors.New("invalid setup fields, reload this step")
	}
	switch action {
	case "install", "restart", "check", "test", "stop":
		if (action == "install" || action == "restart" || action == "stop") && !in.Confirm {
			return errors.New("confirm the service changes first")
		}
		return b.service(ctx, action)
	default:
		if action == "create" && !in.Confirm {
			return errors.New("confirm key custody and recovery before creating a network")
		}
		_, err := b.manager.Do(ctx, action, in)
		if errors.Is(err, os.ErrPermission) || isFileError(err) {
			return errors.New("could not access private storage, check permissions and available space before resuming")
		}
		return err
	}
}

func isFileError(err error) bool {
	_, ok := errors.AsType[*os.PathError](err)
	return ok
}

func (b *backend) service(ctx context.Context, action string) error {
	b.services.Lock()
	defer b.services.Unlock()
	p := b.manager.Status()
	if action == "stop" {
		if p.Phase != "revoked" {
			return errors.New("this action is only available after removal")
		}
	} else if p.Phase != "active" {
		return errors.New("pair both devices before managing services")
	}
	report, err := runtime.Do(ctx, action, b.dir, p.Role, p.PeerID)
	b.mu.Lock()
	b.report, b.generation = report, p.Generation
	b.mu.Unlock()
	return err
}

// A withdrawal can arrive while no browser is open. Try once on each
// wizard launch, including when restarting after an interrupted stop.
// The operator can explicitly retry a failed stop through the local UI.
func (b *backend) watchRemoval(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if b.manager.Status().Phase == "revoked" {
			break
		}
		select {
		case <-ctx.Done():
			if b.manager.Status().Phase != "revoked" {
				return
			}
		case <-tick.C:
		}
	}
	// Ctrl+C must not cancel shutdown of the revoked broker. The runtime
	// enforces its own timeout and records a message if stopping fails.
	_ = b.service(context.WithoutCancel(ctx), "stop")
}
