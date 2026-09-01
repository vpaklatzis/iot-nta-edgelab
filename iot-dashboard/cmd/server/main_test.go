package main

import "testing"

func TestConfigFromEnvClassifierBackendDefaults(t *testing.T) {
	t.Setenv("BATCH_SIZE", "")
	t.Setenv("CLASSIFIER_BACKEND", "")
	t.Setenv("GB_CLASSIFIER_URL", "")
	t.Setenv("LLM_ENABLED", "")

	cfg := configFromEnv()
	if cfg.ClassifierBackend != "llm" {
		t.Errorf("ClassifierBackend = %q, want llm", cfg.ClassifierBackend)
	}
	if cfg.GBClassifierURL != "http://gb-classifier:8090" {
		t.Errorf("GBClassifierURL = %q, want default sidecar URL", cfg.GBClassifierURL)
	}
	if cfg.BatchSize != 500 {
		t.Errorf("BatchSize = %d, want 500", cfg.BatchSize)
	}
	if cfg.LLMEnabled {
		t.Error("LLMEnabled = true without LLM_ENABLED=true")
	}
}

func TestConfigFromEnvClassifierBackendOverrides(t *testing.T) {
	t.Setenv("BATCH_SIZE", "125")
	t.Setenv("CLASSIFIER_BACKEND", " GB ")
	t.Setenv("GB_CLASSIFIER_URL", "http://localhost:8090/")
	t.Setenv("LLM_ENABLED", "true")

	cfg := configFromEnv()
	if cfg.ClassifierBackend != "gb" {
		t.Errorf("ClassifierBackend = %q, want gb", cfg.ClassifierBackend)
	}
	if cfg.GBClassifierURL != "http://localhost:8090" {
		t.Errorf("GBClassifierURL = %q, want trailing slash removed", cfg.GBClassifierURL)
	}
	if cfg.BatchSize != 125 {
		t.Errorf("BatchSize = %d, want 125", cfg.BatchSize)
	}
	if !cfg.LLMEnabled {
		t.Error("LLMEnabled = false with LLM_ENABLED=true")
	}
}

func TestConfigFromEnvRejectsInvalidBatchSizes(t *testing.T) {
	for _, value := range []string{"0", "-1", "not-a-number"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("BATCH_SIZE", value)
			if got := configFromEnv().BatchSize; got != 500 {
				t.Fatalf("BatchSize = %d for %q, want default 500", got, value)
			}
		})
	}
}
