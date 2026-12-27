// Package config defines runtime configuration for the prajnaeye-wbs audit agent.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the top-level runtime configuration.
type Config struct {
	ListenAddr          string
	WorkspaceDir        string
	CacheDir            string
	MaxConcurrentAudits int
	Joern               JoernConfig
	LLM                 LLMConfig
	Agent               AgentConfig
}

// JoernConfig configures how the Joern CPG backend is reached.
type JoernConfig struct {
	// Home is the Joern CLI distribution directory (contains bin/repl-bridge
	// and bin/joern-parse).
	Home string
	// ServerURL points at an already running Joern server. When empty a local
	// server process is started and owned by the audit session.
	ServerURL string
	// AuthToken is sent as "Authorization: Bearer <token>".
	AuthToken      string
	StartupTimeout time.Duration
	QueryTimeout   time.Duration
	BuildTimeout   time.Duration
}

// Enabled reports whether a usable Joern installation is configured.
func (j JoernConfig) Enabled() bool {
	return j.ServerURL != "" || j.Home != ""
}

// LLMConfig configures the OpenAI-compatible chat model.
type LLMConfig struct {
	BaseURL     string
	APIKey      string
	Model       string
	Temperature float64
	MaxTokens   int
}

// AgentConfig configures the tool execution guardrails and the audit loop.
type AgentConfig struct {
	MaxToolCalls      int
	MaxCallsPerTool   int
	ToolTimeout       time.Duration
	AuditTimeout      time.Duration
	MaxResultBytes    int
	MaxResultItems    int
	MaxFindings       int
	MaxCallPathDepth  int
	MaxLLMIterations  int
	ToolCacheEnabled  bool
	ToolCacheMaxItems int
}

// Default returns configuration populated from environment variables.
func Default() Config {
	wd, _ := os.Getwd()
	workspace := envOr("PRAJNAEYE_WBS_WORKSPACE", filepath.Join(wd, "data"))
	return Config{
		ListenAddr:          envOr("PRAJNAEYE_WBS_ADDR", ":8080"),
		WorkspaceDir:        workspace,
		CacheDir:            envOr("PRAJNAEYE_WBS_CACHE_DIR", filepath.Join(workspace, "cache")),
		MaxConcurrentAudits: envInt("PRAJNAEYE_WBS_MAX_CONCURRENT_AUDITS", 2),
		Joern: JoernConfig{
			Home:           envOr("PRAJNAEYE_WBS_JOERN_HOME", detectJoernHome()),
			ServerURL:      envOr("PRAJNAEYE_WBS_JOERN_URL", ""),
			AuthToken:      envOr("PRAJNAEYE_WBS_JOERN_TOKEN", ""),
			StartupTimeout: envDuration("PRAJNAEYE_WBS_JOERN_STARTUP_TIMEOUT", 120*time.Second),
			QueryTimeout:   envDuration("PRAJNAEYE_WBS_JOERN_QUERY_TIMEOUT", 120*time.Second),
			BuildTimeout:   envDuration("PRAJNAEYE_WBS_JOERN_BUILD_TIMEOUT", 15*time.Minute),
		},
		LLM: LLMConfig{
			BaseURL:     envOr("PRAJNAEYE_WBS_LLM_BASE_URL", envOr("OPENAI_BASE_URL", "")),
			APIKey:      envOr("PRAJNAEYE_WBS_LLM_API_KEY", envOr("OPENAI_API_KEY", "")),
			Model:       envOr("PRAJNAEYE_WBS_LLM_MODEL", envOr("OPENAI_MODEL", "gpt-4o-mini")),
			Temperature: envFloat("PRAJNAEYE_WBS_LLM_TEMPERATURE", 0.0),
			MaxTokens:   envInt("PRAJNAEYE_WBS_LLM_MAX_TOKENS", 0),
		},
		Agent: AgentConfig{
			MaxToolCalls:      envInt("PRAJNAEYE_WBS_MAX_TOOL_CALLS", 160),
			MaxCallsPerTool:   envInt("PRAJNAEYE_WBS_MAX_CALLS_PER_TOOL", 60),
			ToolTimeout:       envDuration("PRAJNAEYE_WBS_TOOL_TIMEOUT", 120*time.Second),
			AuditTimeout:      envDuration("PRAJNAEYE_WBS_AUDIT_TIMEOUT", 30*time.Minute),
			MaxResultBytes:    envInt("PRAJNAEYE_WBS_MAX_TOOL_RESULT_BYTES", 60_000),
			MaxResultItems:    envInt("PRAJNAEYE_WBS_MAX_TOOL_RESULT_ITEMS", 200),
			MaxFindings:       envInt("PRAJNAEYE_WBS_MAX_FINDINGS", 50),
			MaxCallPathDepth:  envInt("PRAJNAEYE_WBS_MAX_CALL_PATH_DEPTH", 5),
			MaxLLMIterations:  envInt("PRAJNAEYE_WBS_MAX_LLM_ITERATIONS", 200),
			ToolCacheEnabled:  envBool("PRAJNAEYE_WBS_TOOL_CACHE", true),
			ToolCacheMaxItems: envInt("PRAJNAEYE_WBS_TOOL_CACHE_MAX_ITEMS", 2048),
		},
	}
}

// EnsureDirs creates the workspace and cache directories.
func (c Config) EnsureDirs() error {
	for _, d := range []string{c.WorkspaceDir, c.CacheDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create dir %s: %w", d, err)
		}
	}
	return nil
}

// Validate checks the essential fields for a server/CLI run.
func (c Config) Validate() error {
	if c.LLM.Model == "" {
		return fmt.Errorf("LLM model is empty: set PRAJNAEYE_WBS_LLM_MODEL")
	}
	if c.Agent.MaxToolCalls <= 0 || c.Agent.MaxCallsPerTool <= 0 {
		return fmt.Errorf("tool budget must be positive")
	}
	if c.Agent.ToolTimeout <= 0 || c.Joern.QueryTimeout <= 0 {
		return fmt.Errorf("timeouts must be positive")
	}
	return nil
}

// detectJoernHome finds the Joern CLI distribution in typical locations.
func detectJoernHome() string {
	home, _ := os.UserHomeDir()
	candidates := []string{
		filepath.Join(home, "joern-cli"),
		filepath.Join(home, "joern"),
		filepath.Join(home, "tools", "joern-cli"),
	}
	for _, c := range candidates {
		if isJoernHome(c) {
			return c
		}
	}
	// Fall back to a joern binary on PATH: <prefix>/bin/joern -> <prefix>/..
	if p, err := lookPath("joern"); err == nil {
		dir := filepath.Dir(filepath.Dir(p))
		if isJoernHome(dir) {
			return dir
		}
	}
	return ""
}

func isJoernHome(dir string) bool {
	if dir == "" {
		return false
	}
	for _, bin := range []string{"repl-bridge", "joern-parse"} {
		if fi, err := os.Stat(filepath.Join(dir, "bin", bin)); err != nil || fi.IsDir() {
			return false
		}
	}
	return true
}

func lookPath(name string) (string, error) {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		if secs, err := strconv.Atoi(v); err == nil {
			return time.Duration(secs) * time.Second
		}
	}
	return def
}
