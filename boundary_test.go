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
// Bootstrap dependencies are limited to this module and the standard library.
// Any future external dependency requires an explicit policy review here.
func validateBoundaries(graph importGraph, standard map[string]bool) []string {
	var violations []string
	for source, imports := range graph {
		for _, target := range imports {
			if !within(target, modulePath) {
				if !standard[target] {
					violations = append(violations, fmt.Sprintf("%s -> %s: unapproved external import", source, target))
				}
				continue
			}
			var forbidden []string
			switch {
			case within(source, modulePath+"/core"):
				forbidden = []string{"overlay", "relay", "directory", "enrollment", "cmd"}
			case within(source, modulePath+"/overlay"):
				forbidden = []string{"relay", "directory", "cmd"}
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
		}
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
		for _, target := range []string{"overlay/address", "relay", "directory/state", "enrollment", "cmd/ndx-netd"} {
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
	t.Run("unapproved-external-import", func(t *testing.T) {
		graph := importGraph{modulePath + "/core/identity": {"example.com/unapproved/package"}}
		if violations := validateBoundaries(graph, nil); len(violations) != 1 {
			t.Fatalf("unapproved import must be rejected, got %v", violations)
		}
	})
	t.Run("local-replacement", func(t *testing.T) {
		var module moduleEdit
		if err := json.Unmarshal([]byte(`{"Replace":[{"New":{"Path":"../outside"}}]}`), &module); err != nil {
			t.Fatal(err)
		}
		if violations := validateReplacements(module); len(violations) != 1 {
			t.Fatalf("filesystem replacement must be rejected, got %v", violations)
		}
	})
}

func TestPackageBoundaryAllowedControl(t *testing.T) {
	graph := importGraph{
		modulePath + "/core/identity":     {modulePath + "/core/wire", "fmt"},
		modulePath + "/overlay/transport": {modulePath + "/core/identity", modulePath + "/overlay/address"},
		modulePath + "/directory/state":   {modulePath + "/core/identity", modulePath + "/overlay/address"},
		modulePath + "/overlayextra":      {modulePath + "/directory/state"},
	}
	if violations := validateBoundaries(graph, map[string]bool{"fmt": true}); len(violations) != 0 {
		t.Fatalf("allowed imports rejected: %v", violations)
	}
}
