// SPDX-License-Identifier: Apache-2.0

// Command ndxctl is the ndxctl entry point.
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
		fmt.Println("ndxctl", version.Version)
	}
}
