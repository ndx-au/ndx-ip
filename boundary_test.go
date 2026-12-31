// SPDX-License-Identifier: Apache-2.0

package ndxip_test

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/ndx-au/ndx-ip"

type importGraph map[string][]string

func within(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

// validateBoundaries applies the same policy to repository and control graphs.
// Any future external dependency requires an explicit policy review here.
func validateBoundaries(graph importGraph, standard map[string]bool) []string {
	var violations []string
	for source, imports := range graph {
		// Traverse module-local helpers as well, retaining the original caller's
		// restrictions. External imports are checked only at their direct edge.
		pending := slices.Clone(imports)
		seen := map[string]bool{source: true}
		for len(pending) > 0 {
			dep := pending[0]
			pending = pending[1:]
			if seen[dep] || !within(dep, modulePath) {
				continue
			}
			seen[dep] = true
			for _, child := range graph[dep] {
				if within(child, modulePath) {
					pending = append(pending, child)
				}
			}
		}
		for dep := range seen {
			if dep != source && !slices.Contains(imports, dep) {
				imports = append(slices.Clone(imports), dep)
			}
		}
		for _, target := range imports {
			if within(source, modulePath+"/internal/tlsreload") {
				if !standard[target] {
					violations = append(violations, fmt.Sprintf("%s -> %s: internal/tlsreload must use Go standard library only", source, target))
				}
				continue
			}
			if within(source, modulePath+"/internal/telemetry") {
				if !standard[target] {
					violations = append(violations, fmt.Sprintf("%s -> %s: internal/telemetry must use Go standard library only", source, target))
				}
				continue
			}
			if !within(target, modulePath) {
				if (within(source, modulePath+"/directory") || source == modulePath+"/cmd/ndx-ipd") &&
					(within(target, "go.etcd.io/raft/v3") || target == "go.etcd.io/bbolt" || target == "github.com/miekg/dns" || target == "google.golang.org/protobuf/proto") {
					continue
				}
				if (within(source, modulePath+"/relay") || within(source, modulePath+"/cmd/ndx-relay")) && (target == "github.com/coder/websocket" || target == "golang.zx2c4.com/wireguard/conn") {
					continue
				}
				// The OpenBSD inventory sandbox uses unveil on its socket directory.
				if source == modulePath+"/setup/runtime" && target == "golang.org/x/sys/unix" {
					continue
				}
				if source == modulePath+"/overlay/transport" && within(target, "golang.zx2c4.com/wireguard") {
					continue
				}
				if target == "github.com/fxamacker/cbor/v2" && source == modulePath+"/core/wire" {
					continue
				}
				if !standard[target] {
					violations = append(violations, fmt.Sprintf("%s -> %s: unapproved external import", source, target))
				}
				continue
			}
			var forbidden []string
			switch {
			case within(source, modulePath+"/core"):
				forbidden = []string{"overlay", "relay", "directory", "enrollment", "cmd", "ingress"}
			case within(source, modulePath+"/overlay/admission"):
				forbidden = []string{"overlay/transport", "relay", "directory", "cmd", "ingress"}
			case within(source, modulePath+"/overlay"):
				forbidden = []string{"relay", "directory", "cmd", "ingress"}
			case within(source, modulePath+"/relay") || within(source, modulePath+"/cmd/ndx-relay"):
				forbidden = []string{"directory"}
			}
			for _, subtree := range forbidden {
				if within(target, modulePath+"/"+subtree) {
					violations = append(violations, fmt.Sprintf("%s -> %s: forbidden package boundary", source, target))
				}
			}
		}
	}
	sort.Strings(violations)
	return violations
}

// readImportGraph includes test files and files excluded by build constraints,
// so platform-specific imports cannot silently bypass the guard.
func readImportGraph(root string) (importGraph, error) {
	graph := make(importGraph)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("symlink cannot be inspected: %s", path)
		}
		if entry.Name() == "go.mod" && filepath.Dir(path) != root {
			return fmt.Errorf("nested module cannot bypass boundary inspection: %s", path)
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		source := modulePath
		if relative != "." {
			source += "/" + filepath.ToSlash(relative)
		}
		for _, spec := range file.Imports {
			target, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			graph[source] = append(graph[source], target)
		}
		return nil
	})
	return graph, err
}

func TestPackageBoundaries(t *testing.T) {
	output, err := exec.Command("go", "list", "std").CombinedOutput()
	if err != nil {
		t.Fatalf("list standard packages: %v\n%s", err, output)
	}
	standard := make(map[string]bool)
	for _, name := range strings.Fields(string(output)) {
		standard[name] = true
	}
	graph, err := readImportGraph(".")
	if err != nil {
		t.Fatal(err)
	}
	if violations := validateBoundaries(graph, standard); len(violations) != 0 {
		t.Fatalf("package boundaries violated:\n%s", strings.Join(violations, "\n"))
	}
}

type moduleEdit struct {
	Replace []struct {
		New struct {
			Path    string
			Version string
		}
	}
}

func validateReplacements(module moduleEdit) []string {
	var violations []string
	for _, replacement := range module.Replace {
		if replacement.New.Version == "" {
			violations = append(violations, "filesystem module replacement: "+replacement.New.Path)
			continue
		}
		violations = append(violations, fmt.Sprintf("module replacement: %s@%s", replacement.New.Path, replacement.New.Version))
	}
	return violations
}

func TestNoLocalModuleReplacements(t *testing.T) {
	// Read the actual repository manifest even when a caller uses -modfile.
	output, err := exec.Command("go", "mod", "edit", "-json", "go.mod").CombinedOutput()
	if err != nil {
		t.Fatalf("read module manifest: %v\n%s", err, output)
	}
	var module moduleEdit
	if err := json.Unmarshal(output, &module); err != nil {
		t.Fatal(err)
	}
	if violations := validateReplacements(module); len(violations) != 0 {
		t.Fatal(strings.Join(violations, "\n"))
	}
}

func TestPackageBoundaryKnownBadControl(t *testing.T) {
	for _, source := range []string{"core/identity", "overlay/transport"} {
		for _, target := range []string{"overlay/address", "relay", "directory/state", "enrollment", "cmd/ndx-netd", "ingress", "ingress/phc"} {
			if strings.HasPrefix(source, "overlay/") && (target == "overlay/address" || target == "enrollment") {
				continue
			}
			t.Run(source+"->"+target, func(t *testing.T) {
				graph := importGraph{modulePath + "/" + source: {modulePath + "/" + target}}
				if violations := validateBoundaries(graph, nil); len(violations) != 1 {
					t.Fatalf("known-bad edge must yield one violation, got %v", violations)
				}
			})
		}
	}
	t.Run("transitive-internal", func(t *testing.T) {
		graph := importGraph{modulePath + "/core/wire": {modulePath + "/internal/helper"}, modulePath + "/internal/helper": {modulePath + "/directory"}}
		if len(validateBoundaries(graph, nil)) != 1 {
			t.Fatal("indirect directory import accepted")
		}
	})
	t.Run("unapproved-external-import", func(t *testing.T) {
		if len(validateBoundaries(importGraph{modulePath + "/overlay": {"github.com/fxamacker/cbor/v2"}}, nil)) != 1 {
			t.Fatal("CBOR escaped wire package")
		}
		for _, source := range []string{"core/wire", "overlay/service", "overlay/transportextra", "cmd/ndxctl"} {
			if len(validateBoundaries(importGraph{modulePath + "/" + source: {"golang.zx2c4.com/wireguard/device"}}, nil)) != 1 {
				t.Fatal(source)
			}
		}
		graph := importGraph{modulePath + "/core/identity": {"example.com/unapproved/package"}}
		if violations := validateBoundaries(graph, nil); len(violations) != 1 {
			t.Fatalf("unapproved import must be rejected, got %v", violations)
		}
	})
	t.Run("setup-unix-scope", func(t *testing.T) {
		for _, source := range []string{"core", "overlay", "setup/web", "setup/runtime/child", "setup/runtimeextra"} {
			if len(validateBoundaries(importGraph{modulePath + "/" + source: {"golang.org/x/sys/unix"}}, nil)) != 1 {
				t.Fatal(source)
			}
		}
		if len(validateBoundaries(importGraph{modulePath + "/setup/runtime": {"golang.org/x/sys/windows"}}, nil)) != 1 {
			t.Fatal("unrelated x/sys import accepted")
		}
	})
	t.Run("relay-websocket-scope", func(t *testing.T) {
		for _, source := range []string{"overlay/transport", "core/wire", "cmd/ndxctl", "relayextra", "cmd/ndx-relayextra"} {
			if len(validateBoundaries(importGraph{modulePath + "/" + source: {"github.com/coder/websocket"}}, nil)) != 1 {
				t.Fatal(source)
			}
		}
		for _, source := range []string{"relay", "cmd/ndx-relay"} {
			if len(validateBoundaries(importGraph{modulePath + "/" + source: {"github.com/coder/websocket"}}, nil)) != 0 {
				t.Fatal(source)
			}
		}
	})
	for _, dep := range []string{"go.etcd.io/raft/v3/raftpb", "go.etcd.io/bbolt", "github.com/miekg/dns", "google.golang.org/protobuf/proto"} {
		for _, src := range []string{"overlay", "core", "relay", "directoryextra", "cmd/ndx-ipdextra", "cmd/ndxctl"} {
			if len(validateBoundaries(importGraph{modulePath + "/" + src: {dep}}, nil)) != 1 {
				t.Fatal(src, dep)
			}
		}
	}
	t.Run("local-replacement", func(t *testing.T) {
		var module moduleEdit
		if err := json.Unmarshal([]byte(`{"Replace":[{"New":{"Path":"../outside"}}]}`), &module); err != nil {
			t.Fatal(err)
		}
		if violations := validateReplacements(module); len(violations) != 1 {
			t.Fatalf("filesystem replacement must be rejected, got %v", violations)
		}
	})
	t.Run("remote-replacement", func(t *testing.T) {
		var module moduleEdit
		if err := json.Unmarshal([]byte(`{"Replace":[{"New":{"Path":"github.com/cunicu/circl","Version":"v0.0.0-20230801113412-fec58fc7b5f6"}}]}`), &module); err != nil {
			t.Fatal(err)
		}
		if violations := validateReplacements(module); len(violations) != 1 {
			t.Fatalf("remote fork replacement must be rejected, got %v", violations)
		}
	})
	t.Run("pq-psk-and-admission-boundaries", func(t *testing.T) {
		for _, source := range []string{"core/crypto", "overlay/admission", "overlay/transport"} {
			for _, dep := range []string{"cunicu.li/go-rosenpass", "github.com/cloudflare/circl/kem"} {
				graph := importGraph{modulePath + "/" + source: {dep}}
				if violations := validateBoundaries(graph, nil); len(violations) != 1 {
					t.Fatalf("unapproved PQ-PSK import %s -> %s must be rejected, got %v", source, dep, violations)
				}
			}
		}
		for _, source := range []string{"core/crypto", "overlay/admission"} {
			for _, target := range []string{modulePath + "/overlay/transport", "golang.zx2c4.com/wireguard/device"} {
				graph := importGraph{modulePath + "/" + source: {target}}
				if violations := validateBoundaries(graph, nil); len(violations) != 1 {
					t.Fatalf("forbidden transport import %s -> %s must be rejected, got %v", source, target, violations)
				}
			}
		}
	})
	t.Run("relay-directory-and-tlsreload-stdlib", func(t *testing.T) {
		for _, source := range []string{"relay", "cmd/ndx-relay"} {
			graph := importGraph{modulePath + "/" + source: {modulePath + "/directory/consensus"}}
			if violations := validateBoundaries(graph, nil); len(violations) != 1 {
				t.Fatalf("forbidden directory import %s -> directory/consensus must be rejected, got %v", source, violations)
			}
		}
		for _, target := range []string{modulePath + "/directory/consensus", modulePath + "/core/wire", "example.com/thirdparty"} {
			graph := importGraph{modulePath + "/internal/tlsreload": {target}}
			if violations := validateBoundaries(graph, map[string]bool{"crypto/tls": true}); len(violations) != 1 {
				t.Fatalf("non-stdlib import internal/tlsreload -> %s must be rejected, got %v", target, violations)
			}
		}
	})
	t.Run("telemetry-stdlib-only", func(t *testing.T) {
		for _, target := range []string{modulePath + "/directory/consensus", modulePath + "/core/wire", "github.com/prometheus/client_golang/prometheus", "example.com/thirdparty"} {
			graph := importGraph{modulePath + "/internal/telemetry": {target}}
			if violations := validateBoundaries(graph, map[string]bool{"log/slog": true, "net/http": true}); len(violations) != 1 {
				t.Fatalf("non-stdlib import internal/telemetry -> %s must be rejected, got %v", target, violations)
			}
		}
	})
}

func TestPackageBoundaryAllowedControl(t *testing.T) {
	graph := importGraph{
		modulePath + "/core/wire":         {"github.com/fxamacker/cbor/v2"},
		modulePath + "/core/identity":     {modulePath + "/core/wire", "fmt"},
		modulePath + "/overlay/admission": {modulePath + "/core/wire", modulePath + "/enrollment", modulePath + "/overlay/address", modulePath + "/overlay/service"},
		modulePath + "/overlay/transport": {modulePath + "/core/identity", modulePath + "/overlay/address", modulePath + "/overlay/admission", "golang.zx2c4.com/wireguard/device"},
		modulePath + "/directory/state":   {modulePath + "/core/identity", modulePath + "/overlay/address"},
		modulePath + "/setup/runtime":     {"golang.org/x/sys/unix"},
		modulePath + "/overlayextra":      {modulePath + "/directory/state"},
	}
	if violations := validateBoundaries(graph, map[string]bool{"fmt": true}); len(violations) != 0 {
		t.Fatalf("allowed imports rejected: %v", violations)
	}
}
