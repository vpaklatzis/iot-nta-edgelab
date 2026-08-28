package main

import (
	"math"
	"strings"
	"testing"
	"time"

	"coap-iot-simulator/internal/config"
)

func validConfig() *config.Config {
	return &config.Config{
		Mode:               "attack",
		NumSensors:         1,
		NumReflectors:      1,
		AttackRate:         1,
		ServerPort:         5683,
		VictimPort:         5683,
		CoAPPayloadProfile: "mixed",
		MQTTClients:        1,
		MQTTRate:           1,
		MQTTMalformedRate:  1,
		MQTTDuration:       time.Second,
		MQTTTinyRatio:      -1,
	}
}

func TestValidateCampaignProfiles(t *testing.T) {
	if err := validateConfig(validConfig()); err != nil {
		t.Fatalf("valid defaults rejected: %v", err)
	}
	tests := []struct {
		name string
		edit func(*config.Config)
		want string
	}{
		{"negative seed", func(c *config.Config) { c.Seed = -1 }, "-seed"},
		{"negative sensor duration", func(c *config.Config) { c.SensorDuration = -time.Second }, "-sensor-duration"},
		{"bad MQTT mix", func(c *config.Config) { c.MQTTMessageMix = "other" }, "-mqtt-message-mix"},
		{"bad MQTT payload", func(c *config.Config) { c.MQTTPayloadProfile = "huge" }, "-mqtt-payload-profile"},
		{"bad tiny low", func(c *config.Config) { c.MQTTTinyRatio = -0.5 }, "-mqtt-tiny-ratio"},
		{"bad tiny high", func(c *config.Config) { c.MQTTTinyRatio = 1.01 }, "-mqtt-tiny-ratio"},
		{"bad jitter", func(c *config.Config) { c.MQTTRateJitter = 1.01 }, "-mqtt-rate-jitter"},
		{"NaN jitter", func(c *config.Config) { c.MQTTRateJitter = math.NaN() }, "-mqtt-rate-jitter"},
		{"bad CoAP payload", func(c *config.Config) { c.CoAPPayloadProfile = "huge" }, "-coap-payload-profile"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.edit(cfg)
			if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateConfig error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestValidateMQTTModeSpecificSafety(t *testing.T) {
	cfg := validConfig()
	cfg.Mode = "mqtt-flood"
	cfg.MQTTAttackType = "dos"
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("valid MQTT flood rejected: %v", err)
	}
	cfg.MQTTClients = 0
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "-mqtt-clients") {
		t.Fatalf("zero clients error = %v", err)
	}
}

func TestValidateIgnoresInactiveProtocolCounts(t *testing.T) {
	attackCfg := validConfig()
	attackCfg.NumSensors = 0
	if err := validateConfig(attackCfg); err != nil {
		t.Fatalf("attack mode rejected inactive -sensors=0: %v", err)
	}

	sensorCfg := validConfig()
	sensorCfg.Mode = "sensors"
	sensorCfg.NumReflectors = 0
	sensorCfg.AttackRate = 0
	if err := validateConfig(sensorCfg); err != nil {
		t.Fatalf("sensors mode rejected inactive attack counts: %v", err)
	}
	sensorCfg.NumSensors = 0
	if err := validateConfig(sensorCfg); err == nil || !strings.Contains(err.Error(), "-sensors") {
		t.Fatalf("sensors mode zero-client error = %v", err)
	}
}
