package audit

import (
	"fmt"

	"trpc.group/trpc-go/trpc-agent-go/model"
	"trpc.group/trpc-go/trpc-agent-go/model/openai"

	"prajnaeye-wbs/internal/config"
)

// DefaultModelFactory builds an OpenAI-compatible chat model from config.
func DefaultModelFactory(cfg config.LLMConfig) (model.Model, error) {
	if cfg.Model == "" {
		return nil, fmt.Errorf("LLM model is empty: set PRAJNAEYE_WBS_LLM_MODEL")
	}
	if cfg.APIKey == "" && cfg.BaseURL == "" {
		return nil, fmt.Errorf("LLM is not configured: set PRAJNAEYE_WBS_LLM_API_KEY (and optionally PRAJNAEYE_WBS_LLM_BASE_URL)")
	}
	opts := []openai.Option{}
	if cfg.APIKey != "" {
		opts = append(opts, openai.WithAPIKey(cfg.APIKey))
	}
	if cfg.BaseURL != "" {
		opts = append(opts, openai.WithBaseURL(cfg.BaseURL))
	}
	return openai.New(cfg.Model, opts...), nil
}
