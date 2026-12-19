package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/enatiki/coinomi-private-key-extractor/internal/core"
)

func main() {
	baseDir := flag.String("dir", ".", "directory containing wallet backup files")
	pattern := flag.String("pattern", "*.txt", "glob pattern for backup files")
	wordlist := flag.String("wordlist", "", "optional BIP39 wordlist file path")
	requireKey := flag.Bool("require-key", false, "only report assets with recoverable key material")
	flag.Parse()

	report, err := core.Run(core.Options{
		BaseDir:    *baseDir,
		Pattern:    *pattern,
		Wordlist:   *wordlist,
		RequireKey: *requireKey,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := core.WriteReport(os.Stdout, report); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
