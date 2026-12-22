// SPDX-License-Identifier: Apache-2.0

// Command ndx-relay is the ndx-relay entry point.
package main

import (
	"flag"
	"fmt"

	"github.com/ndx-au/ndx-ip/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("ndx-relay", version.Version)
	}
}
