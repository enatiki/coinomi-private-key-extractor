package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Asset describes a single coin entry found inside a wallet backup.
type Asset struct {
	Symbol  string
	Address string
	KeyHex  string
	KeyHash string
	HasKey  bool
}

// Backup is a parsed Coinomi-style wallet export.
type Backup struct {
	Label    string
	Mnemonic []string
	Assets   []Asset
}

var (
	// ErrEmptyInput is returned when a backup document has no usable content.
	ErrEmptyInput = errors.New("backup document is empty")
	// ErrMissingLabel is returned when a record has no label field.
	ErrMissingLabel = errors.New("backup record is missing a label")
)

// ParseBackup parses a line oriented backup document. Each line is either a
// "label: value" header, a "mnemonic: word word word" entry, or an asset
// record of the form "asset=<symbol> address=<addr> key=<hex>".
func ParseBackup(document string) (Backup, error) {
	backup := Backup{}
	sawContent := false
	for _, rawLine := range strings.Split(document, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sawContent = true
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "label:"):
			backup.Label = strings.TrimSpace(line[len("label:"):])
		case strings.HasPrefix(lower, "mnemonic:"):
			fields := strings.Fields(line[len("mnemonic:"):])
			backup.Mnemonic = append(backup.Mnemonic, fields...)
		case strings.HasPrefix(lower, "asset="):
			asset, err := parseAssetLine(line)
			if err != nil {
				return Backup{}, err
			}
			backup.Assets = append(backup.Assets, asset)
		default:
			return Backup{}, fmt.Errorf("unrecognized backup line: %q", line)
		}
	}
	if !sawContent {
		return Backup{}, ErrEmptyInput
	}
	if backup.Label == "" {
		return Backup{}, ErrMissingLabel
	}
	return backup, nil
}

func parseAssetLine(line string) (Asset, error) {
	asset := Asset{}
	for _, field := range strings.Fields(line) {
		parts := strings.SplitN(field, "=", 2)
		if len(parts) != 2 {
			return Asset{}, fmt.Errorf("malformed asset field: %q", field)
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		value := strings.TrimSpace(parts[1])
		switch key {
		case "asset":
			asset.Symbol = strings.ToUpper(value)
		case "address":
			asset.Address = value
		case "key":
			normalized, err := normalizeKey(value)
			if err != nil {
				return Asset{}, err
			}
			asset.KeyHex = normalized
			asset.HasKey = normalized != ""
		default:
			return Asset{}, fmt.Errorf("unknown asset field: %q", key)
		}
	}
	if asset.Symbol == "" {
		return Asset{}, errors.New("asset record is missing an asset symbol")
	}
	if asset.HasKey {
		digest := sha256.Sum256([]byte(asset.KeyHex))
		asset.KeyHash = hex.EncodeToString(digest[:])
	}
	return asset, nil
}

func normalizeKey(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", nil
	}
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "0x"), "0X")
	if _, err := hex.DecodeString(trimmed); err != nil {
		return "", fmt.Errorf("invalid key material: %w", err)
	}
	return strings.ToLower(trimmed), nil
}

// ValidateMnemonic checks the BIP39 shape of a mnemonic: a supported word
// count and lowercase alphabetic words. Wordlist membership is checked by the
// caller against an externally supplied wordlist file.
func ValidateMnemonic(words []string) error {
	switch len(words) {
	case 12, 15, 18, 21, 24:
	default:
		return fmt.Errorf("unsupported mnemonic length: %d words", len(words))
	}
	for _, word := range words {
		if word == "" {
			return errors.New("mnemonic contains an empty word")
		}
		for _, r := range word {
			if r < 'a' || r > 'z' {
				return fmt.Errorf("mnemonic word %q is not lowercase alphabetic", word)
			}
		}
	}
	return nil
}
