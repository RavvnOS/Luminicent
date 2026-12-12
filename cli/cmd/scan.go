package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/arvind-git04/Luminicent/cli/internal/acquisition"
	"github.com/arvind-git04/Luminicent/cli/internal/envconfig"
	"github.com/arvind-git04/Luminicent/cli/internal/scanner"
	"github.com/spf13/cobra"
)

func NewScanCmd() *cobra.Command {
	return newScanCmd(testCommandDependencies{
		detectTarget:    acquisition.DetectTarget,
		acquireLocal:    acquisition.AcquireLocalProject,
		acquireGit:      acquisition.AcquireGitProjectContext,
		validateEnvFile: envconfig.ValidateFile,
		absPath:         filepath.Abs,
		stat:            os.Stat,
		removeAll:       os.RemoveAll,
		backendURL:      func() string { return os.Getenv(scanner.BackendURLEnv) },
		scanProject: func(ctx context.Context, projectPath string, config scanner.Config) (scanner.Result, error) {
			return scanner.NewClient().Scan(ctx, projectPath, config)
		},
	})
}

func newScanCmd(deps testCommandDependencies) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a local project directory or .zip archive without executing it.",
		Long: "Scan a local project directory or supported .zip archive using the configured LUMINICENT_BACKEND_URL. " +
			"This command is static-analysis only and never builds, runs, or deploys the project. Its current bearer-token " +
			"handoff is not compatible with the backend's GitHub browser-session ownership checks; use the authenticated browser UI for a supported scan.",
		Example: `  luminicent scan ./sample-project
  luminicent scan ./sample-project --env-file .env
  luminicent scan ./project --env KEY=value`,
		Args: cobra.ExactArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			envValues, err := cmd.Flags().GetStringArray("env")
			if err != nil {
				return err
			}
			if err := validateKeyValueList(envValues, "--env"); err != nil {
				return err
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			envFile, err := cmd.Flags().GetString("env-file")
			if err != nil {
				return err
			}
			return runScanCommand(cmd, args[0], envFile, deps)
		},
	}

	cmd.Flags().StringArray("env", nil, "Environment variable in KEY=VALUE format (validated, not sent to the backend).")
	cmd.Flags().String("env-file", "", "Environment file to validate and exclude when scanning a local directory.")
	return cmd
}

func runScanCommand(cmd *cobra.Command, target string, envFile string, deps testCommandDependencies) (resultErr error) {
	projectPath := target
	excludedPaths := []string{}
	info, err := os.Stat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("project path %q does not exist", target)
		}
		return fmt.Errorf("inspect project path: %w", err)
	}
	if info.IsDir() {
		resolved, err := deps.acquireLocal(target)
		if err != nil {
			return fmt.Errorf("acquire local project: %w", err)
		}
		projectPath = resolved
		if envFile != "" {
			resolvedEnvFile, err := deps.absPath(envFile)
			if err != nil {
				return fmt.Errorf("resolve environment file path: %w", err)
			}
			if err := deps.validateEnvFile(resolvedEnvFile); err != nil {
				return fmt.Errorf("validate explicitly supplied environment file: %w", err)
			}
			excludedPaths = append(excludedPaths, resolvedEnvFile)
		} else {
			discoveredEnvFile := filepath.Join(projectPath, ".env")
			_, err := deps.stat(discoveredEnvFile)
			switch {
			case errors.Is(err, os.ErrNotExist):
			case err != nil:
				return fmt.Errorf("check local project environment file: %w", err)
			default:
				if err := deps.validateEnvFile(discoveredEnvFile); err != nil {
					return fmt.Errorf("validate local project environment file: %w", err)
				}
				excludedPaths = append(excludedPaths, discoveredEnvFile)
			}
		}
	} else if info.Mode().IsRegular() {
		if !strings.EqualFold(filepath.Ext(target), ".zip") {
			return fmt.Errorf("unsupported project input %q: only directories and .zip archives are supported", target)
		}
		if envFile != "" {
			return fmt.Errorf("--env-file cannot be applied to an existing ZIP archive; remove sensitive files before creating the archive")
		}
		absPath, err := deps.absPath(target)
		if err != nil {
			return fmt.Errorf("resolve archive path: %w", err)
		}
		projectPath = absPath
	}

	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Scan target: %s\n", target); err != nil {
		return err
	}
	if projectPath != target {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Resolved project path: %s\n", projectPath); err != nil {
			return err
		}
	}

	result, err := deps.scanProject(cmd.Context(), projectPath, scanner.Config{
		BackendURL:   deps.backendURL(),
		APIToken:     os.Getenv(scanner.APITokenEnv),
		ExcludePaths: excludedPaths,
	})
	if err != nil {
		return fmt.Errorf("scan project: %w", err)
	}
	outcome, err := scanner.AssessReport(result.Report)
	if err != nil {
		return fmt.Errorf("validate scanner report: %w", err)
	}
	return writeReport(cmd, outcome, result.Report)
}

func writeReport(cmd *cobra.Command, outcome scanner.ReportOutcome, raw json.RawMessage) error {
	displayReport, err := sanitizeReportPath(raw, outcome.Status)
	if err != nil {
		return fmt.Errorf("prepare scanner report for display: %w", err)
	}
	var formattedReport bytes.Buffer
	if err := json.Indent(&formattedReport, displayReport, "", "  "); err != nil {
		return fmt.Errorf("format scanner report: %w", err)
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Luminicent analysis report (scan %s):\n", outcome.Status); err != nil {
		return err
	}
	if outcome.RiskLevel != "" {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Risk Level: %s (Risk Score: %d/100, Security Score: %d/100, Posture: %s)\n",
			outcome.RiskLevel, outcome.RiskScore, outcome.Score, outcome.ReportStatus); err != nil {
			return err
		}
	} else if outcome.ReportStatus != "" {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Security Score: %d/100 (Posture: %s)\n", outcome.Score, outcome.ReportStatus); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(
		cmd.OutOrStdout(),
		"Findings detected: %t (%d)\n",
		outcome.FindingsDetected,
		outcome.FindingCount,
	); err != nil {
		return err
	}
	if len(outcome.SeverityCounts) > 0 {
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Severity counts: Critical: %d, High: %d, Medium: %d, Low: %d, Unknown: %d\n",
			outcome.SeverityCounts["critical"],
			outcome.SeverityCounts["high"],
			outcome.SeverityCounts["medium"],
			outcome.SeverityCounts["low"],
			outcome.SeverityCounts["unknown"],
		); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Scope: Dockerfile/configuration, project structure, bounded hard-coded credential, TLS/HTTP, CORS/debug, and supported npm dependency checks; no complete OWASP assessment, dynamic vulnerability testing, or exploit verification."); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(
		cmd.OutOrStdout(),
		"Coverage: %d passed, %d with findings, %d failed, %d skipped, %d unsupported, %d incomplete\n",
		outcome.Coverage.Passed,
		outcome.Coverage.Findings,
		outcome.Coverage.Failed,
		outcome.Coverage.Skipped,
		outcome.Coverage.Unsupported,
		outcome.Coverage.Incomplete,
	); err != nil {
		return err
	}
	for _, check := range outcome.Checks {
		if _, err := fmt.Fprintf(
			cmd.OutOrStdout(),
			"Check %s (%s): %s. %s\n",
			check.Name,
			check.Status,
			check.Scope,
			check.Explanation,
		); err != nil {
			return err
		}
	}
	if outcome.Status == "partial" {
		warning := outcome.Explanation
		if warning == "" {
			warning = "Coverage is incomplete. Zero findings does not establish that the project is secure."
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Incomplete analysis warning: %s\n", warning); err != nil {
			return err
		}
	}
	if outcome.Explanation != "" {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Result note: %s\n", outcome.Explanation); err != nil {
			return err
		}
	}
	if len(outcome.Limitations) > 0 {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Analysis limitations:"); err != nil {
			return err
		}
		for _, lim := range outcome.Limitations {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "  - %s\n", lim); err != nil {
				return err
			}
		}
	}
	prioritizedFindings := prioritizeFindings(outcome.Findings)
	if len(prioritizedFindings) > 0 {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Key findings:"); err != nil {
			return err
		}
		for _, f := range prioritizedFindings {
			loc := ""
			if f.File != "" {
				loc = fmt.Sprintf(" [%s", f.File)
				if f.Line > 0 {
					loc += fmt.Sprintf(":%d", f.Line)
				}
				loc += "]"
			}
			rule := ""
			if f.RuleID != "" {
				rule = fmt.Sprintf(" (%s)", f.RuleID)
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "  * [%s] %s%s%s\n", f.Severity, f.Title, rule, loc); err != nil {
				return err
			}
			if f.Confidence != "" {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Confidence: %s\n", f.Confidence); err != nil {
					return err
				}
			}
			if len(f.CWE) > 0 {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      CWE: %s\n", strings.Join(f.CWE, ", ")); err != nil {
					return err
				}
			}
			if f.Dependency != nil {
				dep := f.Dependency
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Dependency: %s@%s (%s, %s)\n", dep.Package, dep.InstalledVersion, dep.Ecosystem, dep.Relationship); err != nil {
					return err
				}
				if f.FixedVersion != "" {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Fixed Version: %s\n", f.FixedVersion); err != nil {
						return err
					}
				}
				if len(f.CVEIDs) > 0 {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      CVE: %s\n", strings.Join(f.CVEIDs, ", ")); err != nil {
						return err
					}
				}
				if len(f.GHSAIDs) > 0 {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      GHSA: %s\n", strings.Join(f.GHSAIDs, ", ")); err != nil {
						return err
					}
				}
				if f.CVSSScore != nil {
					vector := ""
					if f.CVSSVector != "" {
						vector = fmt.Sprintf(" (%s)", f.CVSSVector)
					}
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      CVSS: %.1f%s\n", *f.CVSSScore, vector); err != nil {
						return err
					}
				}
			}
			if f.CVSSScore != nil && f.Dependency == nil {
				vector := ""
				if f.CVSSVector != "" {
					vector = fmt.Sprintf(" (%s)", f.CVSSVector)
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      CVSS: %.1f%s\n", *f.CVSSScore, vector); err != nil {
					return err
				}
			}
			if f.ImpactWeight != nil {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Risk Contribution: %.2f\n", *f.ImpactWeight); err != nil {
					return err
				}
			}
			if f.SeverityRationale != "" {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Severity Rationale: %s\n", f.SeverityRationale); err != nil {
					return err
				}
			}
			if f.Evidence != "" {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Evidence: %s\n", f.Evidence); err != nil {
					return err
				}
			}
			if f.Remediation != "" {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "      Remediation: %s\n", f.Remediation); err != nil {
					return err
				}
			}
		}

		depFindings := filterDependencyFindings(prioritizedFindings)
		if len(depFindings) > 0 {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Dependency vulnerability audit:"); err != nil {
				return err
			}
			for _, df := range depFindings {
				dep := df.Dependency
				advisory := ""
				if len(df.CVEIDs) > 0 {
					advisory = strings.Join(df.CVEIDs, ", ")
				} else if dep != nil && dep.AdvisoryID != "" {
					advisory = dep.AdvisoryID
				}
				cvss := "N/A"
				if df.CVSSScore != nil {
					cvss = fmt.Sprintf("%.1f", *df.CVSSScore)
				}
				fixed := "None"
				if df.FixedVersion != "" {
					fixed = df.FixedVersion
				}
				pkg := "unknown"
				eco := "npm"
				ver := "unknown"
				rel := "direct"
				if dep != nil {
					pkg = dep.Package
					eco = dep.Ecosystem
					ver = dep.InstalledVersion
					rel = dep.Relationship
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "  - %s (%s) %s [%s] | Advisory: %s | CVSS: %s | Fixed in: %s\n",
					pkg, eco, ver, rel, advisory, cvss, fixed); err != nil {
					return err
				}
				if df.Remediation != "" {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "    Remediation: %s\n", df.Remediation); err != nil {
						return err
					}
				}
			}
		}
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), formattedReport.String()); err != nil {
		return err
	}
	if outcome.FindingsDetected {
		return FindingsError{Count: outcome.FindingCount}
	}
	if outcome.Status == "partial" {
		if outcome.Explanation != "" {
			return fmt.Errorf("%s", outcome.Explanation)
		}
		return fmt.Errorf("scan completed with partial results; one or more checks failed")
	}
	return nil
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

func confidenceRank(confidence string) int {
	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func dependencyRelRank(dep *scanner.FindingDependency) int {
	if dep == nil {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(dep.Relationship)) {
	case "direct":
		return 2
	case "transitive":
		return 1
	default:
		return 0
	}
}

func prioritizeFindings(findings []scanner.FindingDetail) []scanner.FindingDetail {
	sorted := make([]scanner.FindingDetail, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		sevA, sevB := severityRank(a.Severity), severityRank(b.Severity)
		if sevA != sevB {
			return sevA > sevB
		}
		confA, confB := confidenceRank(a.Confidence), confidenceRank(b.Confidence)
		if confA != confB {
			return confA > confB
		}
		cvssA := -1.0
		if a.CVSSScore != nil {
			cvssA = *a.CVSSScore
		}
		cvssB := -1.0
		if b.CVSSScore != nil {
			cvssB = *b.CVSSScore
		}
		if cvssA != cvssB {
			return cvssA > cvssB
		}
		weightA := 0.0
		if a.ImpactWeight != nil {
			weightA = *a.ImpactWeight
		}
		weightB := 0.0
		if b.ImpactWeight != nil {
			weightB = *b.ImpactWeight
		}
		if weightA != weightB {
			return weightA > weightB
		}
		relA, relB := dependencyRelRank(a.Dependency), dependencyRelRank(b.Dependency)
		if relA != relB {
			return relA > relB
		}
		titleA := a.Title
		if titleA == "" {
			titleA = a.ID
		}
		titleB := b.Title
		if titleB == "" {
			titleB = b.ID
		}
		if titleA != titleB {
			return titleA < titleB
		}
		return a.ID < b.ID
	})
	return sorted
}

func filterDependencyFindings(findings []scanner.FindingDetail) []scanner.FindingDetail {
	deps := make([]scanner.FindingDetail, 0)
	for _, f := range findings {
		if f.Category == "dependency" || f.Dependency != nil {
			deps = append(deps, f)
		}
	}
	return deps
}
