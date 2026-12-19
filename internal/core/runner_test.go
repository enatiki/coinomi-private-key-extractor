package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleBackup = "# coinomi export\nlabel: vault-one\nmnemonic: alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima\nasset=btc address=legacy-demo key=deadbeef\nasset=ltc address=legacy-demo-two\n"

func TestParseBackupExtractsAssets(t *testing.T) {
	backup, err := ParseBackup(sampleBackup)
	if err != nil {
		t.Fatalf("ParseBackup returned error: %v", err)
	}
	if backup.Label != "vault-one" {
		t.Fatalf("unexpected label: %q", backup.Label)
	}
	if len(backup.Mnemonic) != 12 {
		t.Fatalf("expected 12 mnemonic words, got %d", len(backup.Mnemonic))
	}
	if err := ValidateMnemonic(backup.Mnemonic); err != nil {
		t.Fatalf("ValidateMnemonic returned error: %v", err)
	}
	if len(backup.Assets) != 2 {
		t.Fatalf("expected 2 assets, got %d", len(backup.Assets))
	}
	first := backup.Assets[0]
	if first.Symbol != "BTC" || first.KeyHex != "deadbeef" || !first.HasKey {
		t.Fatalf("unexpected first asset: %+v", first)
	}
	if len(first.KeyHash) != 64 {
		t.Fatalf("expected 64 char key hash, got %d", len(first.KeyHash))
	}
	if backup.Assets[1].HasKey {
		t.Fatalf("second asset should not carry key material")
	}
}

func TestRunScansDirectoryAndFilters(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wallet.txt"), []byte(sampleBackup), 0o600); err != nil {
		t.Fatalf("cannot write fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.txt"), []byte("asset=btc address=only\n"), 0o600); err != nil {
		t.Fatalf("cannot write fixture: %v", err)
	}

	report, err := Run(Options{BaseDir: dir, Pattern: "*.txt", RequireKey: true})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if report.FilesScanned != 2 || report.Backups != 1 {
		t.Fatalf("unexpected counters: %+v", report)
	}
	if len(report.Warnings) != 1 {
		t.Fatalf("expected one warning, got %d", len(report.Warnings))
	}
	if len(report.Findings) != 1 || report.Findings[0].Symbol != "BTC" {
		t.Fatalf("unexpected findings: %+v", report.Findings)
	}

	var out bytes.Buffer
	if err := WriteReport(&out, report); err != nil {
		t.Fatalf("WriteReport returned error: %v", err)
	}
	if !strings.Contains(out.String(), "findings=1") {
		t.Fatalf("report output missing findings count: %q", out.String())
	}
}
