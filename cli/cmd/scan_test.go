package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arvind-git04/Luminicent/cli/internal/scanner"
)

func TestScanCommandHelpIncludesUsage(t *testing.T) {
	cmd := NewScanCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	if err := cmd.Help(); err != nil {
		t.Fatalf("help: %v", err)
	}
	if !strings.Contains(output.String(), "scan <path>") {
		t.Fatalf("help output = %q, want scan usage", output.String())
	}
}

func TestScanCommandAcceptsZipArchiveInput(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "project.zip")
	if err := writeZipArchive(archivePath, map[string]string{"package.json": `{"name":"demo"}`}); err != nil {
		t.Fatalf("write zip archive: %v", err)
	}

	deps := defaultTestCommandDependencies()
	called := false
	deps.scanProject = func(ctx context.Context, projectPath string, config scanner.Config) (scanner.Result, error) {
		called = true
		if !strings.EqualFold(filepath.Ext(projectPath), ".zip") {
			t.Fatalf("scan project path = %q, want .zip archive input", projectPath)
		}
		return scanner.Result{Report: withFullCheckList(validCommandReport())}, nil
	}

	cmd := newScanCmd(deps)
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs([]string{archivePath})
	t.Setenv(scanner.APITokenEnv, "test-token")
	t.Setenv(scanner.BackendURLEnv, "http://backend.test")

	if err := cmd.Execute(); ExitCode(err) != 1 {
		t.Fatalf("execute scan command error = %v, want partial-coverage exit code 1", err)
	}
	if !called {
		t.Fatal("scan command did not invoke the scanner")
	}
	if !strings.Contains(output.String(), "Scan target:") {
		t.Fatalf("output = %q, want scan target banner", output.String())
	}
}

func TestScanCommandRejectsEnvFileFlagForExistingZip(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "project.zip")
	if err := writeZipArchive(archivePath, map[string]string{"README.md": "fixture"}); err != nil {
		t.Fatalf("write zip archive: %v", err)
	}
	envPath := filepath.Join(t.TempDir(), "project.env")
	if err := os.WriteFile(envPath, []byte("KEY=example\n"), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	deps := defaultTestCommandDependencies()
	deps.scanProject = func(context.Context, string, scanner.Config) (scanner.Result, error) {
		t.Fatal("scanner must not receive an archive with an unapplied exclusion")
		return scanner.Result{}, nil
	}
	err := executeScanCommand(t, deps, archivePath, "--env-file", envPath)
	if err == nil || !strings.Contains(err.Error(), "cannot be applied to an existing ZIP archive") {
		t.Fatalf("execute scan command error = %v, want explicit ZIP env-file rejection", err)
	}
}

func writeZipArchive(path string, files map[string]string) error {
	archive, err := os.Create(path)
	if err != nil {
		return err
	}
	defer archive.Close()

	writer := zip.NewWriter(archive)
	for name, content := range files {
		entry, err := writer.Create(name)
		if err != nil {
			_ = writer.Close()
			return err
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			_ = writer.Close()
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return nil
}

func executeScanCommand(t *testing.T, deps testCommandDependencies, args ...string) error {
	t.Helper()
	cmd := newScanCmd(deps)
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs(args)
	return cmd.Execute()
}
