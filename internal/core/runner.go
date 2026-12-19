package core

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Options controls a batch recovery scan.
type Options struct {
	BaseDir    string
	Pattern    string
	Wordlist   string
	RequireKey bool
}

// Finding is a single asset recovered from a backup file.
type Finding struct {
	File     string
	Label    string
	Symbol   string
	Address  string
	KeyHex   string
	KeyHash  string
	Mnemonic int
}

// Report aggregates every finding produced by a scan.
type Report struct {
	FilesScanned int
	Backups      int
	Findings     []Finding
	Warnings     []string
}

// Run scans BaseDir for backup files matching Pattern, parses each one and
// collects the recoverable key material. It never touches the network.
func Run(opts Options) (Report, error) {
	report := Report{}
	if opts.BaseDir == "" {
		return report, fmt.Errorf("base directory is required")
	}
	pattern := opts.Pattern
	if pattern == "" {
		pattern = "*.txt"
	}
	wordlist, err := loadWordlist(opts.Wordlist)
	if err != nil {
		return report, err
	}
	entries, err := filepath.Glob(filepath.Join(opts.BaseDir, pattern))
	if err != nil {
		return report, fmt.Errorf("invalid pattern %q: %w", pattern, err)
	}
	sort.Strings(entries)
	for _, path := range entries {
		info, statErr := os.Stat(path)
		if statErr != nil || info.IsDir() {
			continue
		}
		report.FilesScanned++
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: %v", filepath.Base(path), readErr))
			continue
		}
		backup, parseErr := ParseBackup(string(data))
		if parseErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: %v", filepath.Base(path), parseErr))
			continue
		}
		report.Backups++
		if len(backup.Mnemonic) > 0 {
			if err := ValidateMnemonic(backup.Mnemonic); err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			} else if len(wordlist) > 0 {
				if missing := missingWords(backup.Mnemonic, wordlist); len(missing) > 0 {
					report.Warnings = append(report.Warnings, fmt.Sprintf("%s: words outside wordlist: %s", filepath.Base(path), strings.Join(missing, ",")))
				}
			}
		}
		for _, asset := range backup.Assets {
			if opts.RequireKey && !asset.HasKey {
				continue
			}
			report.Findings = append(report.Findings, Finding{
				File:     filepath.Base(path),
				Label:    backup.Label,
				Symbol:   asset.Symbol,
				Address:  asset.Address,
				KeyHex:   asset.KeyHex,
				KeyHash:  asset.KeyHash,
				Mnemonic: len(backup.Mnemonic),
			})
		}
	}
	return report, nil
}

func loadWordlist(path string) (map[string]struct{}, error) {
	if path == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open wordlist: %w", err)
	}
	defer file.Close()
	words := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if word != "" {
			words[word] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("cannot read wordlist: %w", err)
	}
	return words, nil
}

func missingWords(mnemonic []string, wordlist map[string]struct{}) []string {
	missing := make([]string, 0)
	for _, word := range mnemonic {
		if _, ok := wordlist[word]; !ok {
			missing = append(missing, word)
		}
	}
	return missing
}

// WriteReport renders the scan result as a stable, human readable table.
func WriteReport(w io.Writer, report Report) error {
	writer := bufio.NewWriter(w)
	fmt.Fprintf(writer, "files=%d backups=%d findings=%d warnings=%d\n",
		report.FilesScanned, report.Backups, len(report.Findings), len(report.Warnings))
	for _, finding := range report.Findings {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n",
			finding.File, finding.Label, finding.Symbol, finding.Address, finding.KeyHash)
	}
	for _, warning := range report.Warnings {
		fmt.Fprintf(writer, "warning\t%s\n", warning)
	}
	return writer.Flush()
}
