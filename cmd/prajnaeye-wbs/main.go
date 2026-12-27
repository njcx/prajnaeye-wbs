// Command prajnaeye-wbs runs a pure white-box code audit agent: it explores a
// repository, drives Joern evidence tools through an OpenAI-compatible LLM and
// produces a structured report. It also serves the same functionality over a
// small Gin HTTP API.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"prajnaeye-wbs/internal/audit"
	"prajnaeye-wbs/internal/config"
	"prajnaeye-wbs/internal/server"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "audit":
		os.Exit(runAudit(os.Args[2:]))
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "doctor":
		os.Exit(runDoctor())
	case "version", "--version", "-v":
		fmt.Println("prajnaeye-wbs", version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `prajnaeye-wbs - autonomous white-box code audit agent (Go + Gin + Joern + trpc-agent-go)

Usage:
  prajnaeye-wbs audit  --repo <path|git-url> [--branch B] [--out report.json] [--max-tool-calls N] [--max-calls-per-tool N] [--model M]
  prajnaeye-wbs serve  [--addr :8080]
  prajnaeye-wbs doctor
  prajnaeye-wbs version

Environment:
  PRAJNAEYE_WBS_LLM_BASE_URL / OPENAI_BASE_URL   OpenAI-compatible API base URL
  PRAJNAEYE_WBS_LLM_API_KEY  / OPENAI_API_KEY    API key
  PRAJNAEYE_WBS_LLM_MODEL    / OPENAI_MODEL      model name (default gpt-4o-mini)
  PRAJNAEYE_WBS_JOERN_HOME                       Joern CLI directory (auto-detected: ~/joern-cli)
  PRAJNAEYE_WBS_JOERN_URL                        use an already running Joern server instead of launching one
  PRAJNAEYE_WBS_JOERN_TOKEN                      bearer token for the Joern server
  PRAJNAEYE_WBS_WORKSPACE                        workspace directory (default ./data)
  PRAJNAEYE_WBS_CACHE_DIR                        CPG cache directory (default <workspace>/cache)
  PRAJNAEYE_WBS_MAX_TOOL_CALLS                   total tool-call budget (default 160)
  PRAJNAEYE_WBS_MAX_CALLS_PER_TOOL               per-tool budget (default 60)
  PRAJNAEYE_WBS_TOOL_TIMEOUT                     per-tool timeout (default 120s)
  PRAJNAEYE_WBS_AUDIT_TIMEOUT                    audit timeout (default 30m)
  PRAJNAEYE_WBS_ADDR                             server listen address (default :8080)
`)
}

func setupLogger(debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug || strings.EqualFold(os.Getenv("PRAJNAEYE_WBS_LOG_LEVEL"), "debug") {
		level = slog.LevelDebug
	}
	l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(l)
	return l
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}
func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository path or git URL (required)")
	branch := fs.String("branch", "", "optional git branch for URL clones")
	out := fs.String("out", "", "write the report JSON to this file instead of stdout")
	maxCalls := fs.Int("max-tool-calls", 0, "override the total tool-call budget")
	maxPerTool := fs.Int("max-calls-per-tool", 0, "override the per-tool call budget")
	modelName := fs.String("model", "", "override the LLM model name")
	debug := fs.Bool("debug", false, "enable debug logging")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *repo == "" {
		fmt.Fprintln(os.Stderr, "error: --repo is required")
		return 2
	}
	logger := setupLogger(*debug)
	cfg := config.Default()
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if err := cfg.EnsureDirs(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	svc := audit.NewService(cfg, logger, audit.DefaultModelFactory)
	ctx, stop := signalContext()
	defer stop()
	started, err := svc.Start(ctx, audit.Request{
		Repo: *repo, Branch: *branch,
		MaxToolCalls: *maxCalls, MaxCallsPerTool: *maxPerTool, Model: *modelName,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: start audit:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "audit %s started for %s (model=%s)\n", started.ID, started.RepoSource, started.Model)
	final, err := svc.Wait(ctx, started.ID)
	if err != nil && final.ID == "" {
		fmt.Fprintln(os.Stderr, "error: wait:", err)
		return 1
	}
	report := final.Report
	if report == nil {
		fmt.Fprintln(os.Stderr, "error: audit produced no report (status="+string(final.Status)+")")
		return 1
	}
	data, _ := json.MarshalIndent(report, "", "  ")
	if *out != "" {
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "error: write report:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "report written to %s\n", *out)
	} else {
		fmt.Println(string(data))
	}
	fmt.Fprintf(os.Stderr, "audit %s finished: status=%s verified=%d rejected=%d duration=%dms\n",
		final.ID, final.Status, len(report.Findings), len(report.Rejected), final.DurationMS)
	if final.Status == audit.StatusFailed {
		fmt.Fprintf(os.Stderr, "audit error: %s\n", final.Error)
		return 1
	}
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "", "listen address (default from PRAJNAEYE_WBS_ADDR or :8080)")
	debug := fs.Bool("debug", false, "enable debug logging")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logger := setupLogger(*debug)
	cfg := config.Default()
	if *addr != "" {
		cfg.ListenAddr = *addr
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if err := cfg.EnsureDirs(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	svc := audit.NewService(cfg, logger, audit.DefaultModelFactory)
	srv := server.New(cfg, svc, logger)
	ctx, stop := signalContext()
	defer stop()
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error: server:", err)
		return 1
	}
	return 0
}

func runDoctor() int {
	cfg := config.Default()
	ok := true
	fmt.Println("prajnaeye-wbs", version, "environment check")
	fmt.Println("  workspace:", cfg.WorkspaceDir)
	fmt.Println("  cache dir:", cfg.CacheDir)
	if err := cfg.EnsureDirs(); err != nil {
		fmt.Println("  [FAIL] cannot create workspace dirs:", err)
		ok = false
	} else {
		fmt.Println("  [ok] workspace dirs writable")
	}
	// Joern checks.
	fmt.Println("  joern home:", strings.TrimSpace(cfg.Joern.Home))
	if cfg.Joern.ServerURL != "" {
		fmt.Println("  [ok] using external Joern server:", cfg.Joern.ServerURL)
	} else if cfg.Joern.Home != "" {
		for _, bin := range []string{"repl-bridge", "joern-parse"} {
			p := filepath.Join(cfg.Joern.Home, "bin", bin)
			if fi, err := os.Stat(p); err != nil || fi.IsDir() {
				fmt.Printf("  [FAIL] missing %s\n", p)
				ok = false
			} else {
				fmt.Printf("  [ok] %s\n", p)
			}
		}
		if out, err := exec.Command("java", "-version").CombinedOutput(); err != nil {
			fmt.Println("  [FAIL] java not found in PATH:", err)
			ok = false
		} else {
			first := strings.Split(strings.TrimSpace(string(out)), "\n")[0]
			fmt.Println("  [ok]", first)
		}
	} else {
		fmt.Println("  [FAIL] Joern not found: set PRAJNAEYE_WBS_JOERN_HOME to your joern-cli directory (usually ~/joern-cli)")
		ok = false
	}
	// LLM checks.
	fmt.Println("  llm model:", cfg.LLM.Model)
	if cfg.LLM.BaseURL != "" {
		fmt.Println("  llm base url:", cfg.LLM.BaseURL)
	}
	if cfg.LLM.APIKey == "" && cfg.LLM.BaseURL == "" {
		fmt.Println("  [FAIL] LLM not configured: set PRAJNAEYE_WBS_LLM_API_KEY (and PRAJNAEYE_WBS_LLM_BASE_URL for non-OpenAI endpoints)")
		ok = false
	} else {
		fmt.Println("  [ok] LLM credentials present")
	}
	fmt.Printf("  budgets: total=%d per_tool=%d tool_timeout=%s audit_timeout=%s\n",
		cfg.Agent.MaxToolCalls, cfg.Agent.MaxCallsPerTool, cfg.Agent.ToolTimeout, cfg.Agent.AuditTimeout)
	if !ok {
		fmt.Println("doctor: FAILED (fix the items above)")
		return 1
	}
	fmt.Println("doctor: OK")
	return 0
}
