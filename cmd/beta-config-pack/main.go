// beta-config-pack is the operator-side tool that encrypts the beta exit
// config for upload to the Worker / GitHub Pages. It is NOT shipped in
// the app. Usage: beta-config-pack plain.json config.enc
// plain.json: {"version":1,"exits":[{"name":"US-1","host":"...","port":8388,
// "method":"chacha20-ietf-poly1305","password":"..."}, ...]}
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/dalroot/muse-cleaner/pkg/betaconfig"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: beta-config-pack plain.json config.enc")
		os.Exit(2)
	}
	plain, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var cfg betaconfig.Config
	if err := json.Unmarshal(plain, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "invalid config json:", err)
		os.Exit(1)
	}
	if len(cfg.Exits) == 0 {
		fmt.Fprintln(os.Stderr, "config has no exits")
		os.Exit(1)
	}
	blob, err := betaconfig.Encrypt(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], blob, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes, %d exits)\n", os.Args[2], len(blob), len(cfg.Exits))
}
