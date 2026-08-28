// Command simulator runs a CoAP IoT network simulation on a single host.
//
// Four modes are supported:
//
//	normal  – Starts a CoAP UDP server (gateway) and N sensor clients that
//	          behave like Raspberry Pi devices. Each sensor periodically sends
//	          a GET request for its resource (temperature, humidity, pressure,
//	          or motion) and logs both legs of the exchange as "Benign" traffic.
//	          Use this for a fully self-contained local simulation.
//
//	sensors – Runs only the N sensor clients, targeting an external CoAP server
//	          (e.g. the coap-mqtt-gateway). This is the mode used in Docker
//	          Compose where the gateway is a separate container. No local server
//	          is started; sensors connect directly to -server-ip / -server-port.
//
//	attack  – Simulates a CoAP Amplification DDoS attack. N reflector goroutines
//	          flood a victim IP:port with CoAP NON 2.05 Content responses at a
//	          configurable aggregate rate for a fixed duration. Every packet is
//	          logged as "CoAP Amplification" with spoofed metadata matching the
//	          GothamDataset2025 capture format (ip.flags=0x00, TTL=251, both
//	          ports 5683).
//
//	chaos   – Sustained, varied attack simulation. Runs indefinitely (until
//	          Ctrl-C), cycling through randomly selected attack scenarios with
//	          random quiet periods in between. Scenarios include: probe (low
//	          rate), short burst, full flood, sustained medium, ramp-up,
//	          micro-pulses, and slow drain. Designed to test the LLM
//	          classifier's ability to detect varied attack patterns.
//
// Output is a CSV file whose schema is identical to the GothamDataset2025
// processed CoAP captures and can be fed directly into the IoT-NTA-Trainer
// pipeline.
//
// Usage:
//
//	# Self-contained normal IoT traffic (runs until Ctrl-C)
//	./simulator -mode normal -server-ip 127.0.0.1 -sensors 4 -interval 2s -log normal.csv
//
//	# Sensor-only clients targeting an external gateway
//	./simulator -mode sensors -server-ip 192.168.1.10 -sensors 4 -interval 2s -log sensors.csv
//
//	# CoAP Amplification attack burst (runs for --duration then exits)
//	./simulator -mode attack -victim-ip 127.0.0.1 -reflectors 20 -rate 18000 -duration 15s -log attack.csv
//
//	# Sustained varied attack (runs until Ctrl-C)
//	./simulator -mode chaos -victim-ip 127.0.0.1 -chaos-min-pause 10s -chaos-max-pause 60s -log chaos.csv
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"coap-iot-simulator/internal/attack"
	"coap-iot-simulator/internal/coap"
	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/logger"
)

func main() {
	cfg := &config.Config{}

	flag.Int64Var(&cfg.Seed, "seed", 0,
		"Campaign RNG seed (positive = reproducible per-client streams; 0 = choose and log a time-based seed)")

	flag.StringVar(&cfg.Mode, "mode", "normal",
		"Simulation mode: normal | sensors | attack | chaos")

	// Normal mode flags
	flag.StringVar(&cfg.ServerIP, "server-ip", "127.0.0.1",
		"IP address the CoAP server binds to (normal mode)")
	flag.IntVar(&cfg.ServerPort, "server-port", 5683,
		"UDP port the CoAP server listens on")
	flag.IntVar(&cfg.NumSensors, "sensors", 3,
		"Number of concurrent sensor clients (normal mode)")
	flag.DurationVar(&cfg.SensorInterval, "interval", 2*time.Second,
		"How often each sensor polls the server (e.g. 1s, 500ms)")
	flag.DurationVar(&cfg.SensorDuration, "sensor-duration", 0,
		"Finite sensors-mode campaign duration (0 preserves legacy run-until-signal behavior)")

	// Attack mode flags
	flag.StringVar(&cfg.VictimIP, "victim-ip", "127.0.0.1",
		"Victim IP address (attack mode)")
	flag.IntVar(&cfg.VictimPort, "victim-port", 5683,
		"Victim CoAP port (attack mode)")
	flag.IntVar(&cfg.NumReflectors, "reflectors", 10,
		"Number of simulated reflector goroutines (attack mode)")
	flag.IntVar(&cfg.AttackRate, "rate", 18000,
		"Aggregate attack packets per second across all reflectors")
	flag.DurationVar(&cfg.AttackDuration, "duration", 15*time.Second,
		"How long the attack burst runs before the program exits")

	// Chaos mode flags
	flag.DurationVar(&cfg.ChaosMinPause, "chaos-min-pause", 10*time.Second,
		"Minimum quiet period between chaos scenarios")
	flag.DurationVar(&cfg.ChaosMaxPause, "chaos-max-pause", 60*time.Second,
		"Maximum quiet period between chaos scenarios")

	// Realism / hardening knobs (Tracks 1–2): break trivial benign/attack separability.
	flag.Float64Var(&cfg.SensorIntervalJitter, "sensor-jitter", 0.3,
		"Fractional jitter on the benign poll interval (0 disables)")
	flag.Float64Var(&cfg.BenignBurstProb, "benign-burst-prob", 0.0,
		"Per-tick probability a sensor fires a legitimate bulk/firmware burst (high-volume benign)")
	flag.IntVar(&cfg.BenignBurstMin, "benign-burst-min", 20,
		"Min request/response pairs in a benign burst")
	flag.IntVar(&cfg.BenignBurstMax, "benign-burst-max", 120,
		"Max request/response pairs in a benign burst")
	flag.Float64Var(&cfg.AttackRateJitter, "attack-jitter", 0.3,
		"Fractional jitter on the attack inter-packet interval")
	flag.Float64Var(&cfg.PacketLossProb, "attack-loss", 0.0,
		"Probability a reflector skips a send (models packet loss / variable rate)")
	flag.IntVar(&cfg.SourcePoolSize, "source-pool", 0,
		"Distinct reflector source IPs in CSV metadata (0 => -reflectors); does not alter live gateway IP/ports")
	flag.Float64Var(&cfg.AmpDecoyRatio, "amp-decoy-ratio", 0.0,
		"Paired-decoy evasion: fraction of reflected responses preceded by a small spoofed GET (request leg) so windows show matched REQ/RESP pairs (0 => off, 1 => one GET per response)")
	flag.BoolVar(&cfg.AmpObserve, "amp-observe", false,
		"RFC 7641 Observe amplification: each reflector sends one genuine Observe registration (GET) then streams 2.05 notifications (one real request => many solicited responses)")
	flag.StringVar(&cfg.CoAPPayloadProfile, "coap-payload-profile", "mixed",
		"CoAP response payload profile for attack/normal/sensors: mixed (legacy) | small (64-127B) | large (600-1199B). Benign clients request the deterministic size from a compatible gateway; this does not synthesize source-port diversity")

	// MQTT flood mode flags
	flag.StringVar(&cfg.MQTTBroker, "mqtt-broker", "tcp://localhost:1883",
		"MQTT broker URL (mqtt-flood mode)")
	flag.StringVar(&cfg.MQTTAttackType, "mqtt-attack-type", "dos",
		"MQTT attack scenario: dos | malformed (the combined8 MQTT classes)")
	flag.IntVar(&cfg.MQTTClients, "mqtt-clients", 5,
		"Number of concurrent MQTT client goroutines (mqtt-flood mode)")
	flag.IntVar(&cfg.MQTTRate, "mqtt-rate", 5000,
		"Aggregate attack packets per second (mqtt-flood mode)")
	flag.IntVar(&cfg.MQTTMalformedRate, "mqtt-malformed-rate", 35,
		"Aggregate pkts/s for -mqtt-attack-type=malformed — NORMAL band (<53) so it reads rate=NORMAL + tiny=HIGH")
	flag.DurationVar(&cfg.MQTTDuration, "mqtt-duration", 30*time.Second,
		"How long the MQTT attack runs (mqtt-flood mode)")
	flag.StringVar(&cfg.MQTTMessageMix, "mqtt-message-mix", "",
		"MQTT message mix override: connect-heavy | telemetry-mixed (empty preserves the legacy mode-specific default)")
	flag.StringVar(&cfg.MQTTPayloadProfile, "mqtt-payload-profile", "",
		"MQTT payload override: small (48-79B) | normal (480-499B) | large (1200-1499B); empty preserves the legacy mode-specific default exactly")
	flag.Float64Var(&cfg.MQTTTinyRatio, "mqtt-tiny-ratio", -1,
		"Fraction of non-keepalive MQTT messages made 4-9B in [0,1] (explicit payload campaigns use a deterministic quota; omitted payload profiles preserve legacy Bernoulli draws)")
	flag.Func("mqtt-rate-jitter",
		"Fractional per-message MQTT interval jitter in [0,1] (omitted: attack=0, benign=legacy 0.3; pass 0 explicitly for fixed benign cadence)",
		func(value string) error {
			parsed, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return fmt.Errorf("invalid MQTT rate jitter %q: %w", value, err)
			}
			cfg.MQTTRateJitter = parsed
			cfg.MQTTRateJitterSet = true
			return nil
		})

	// TCP / network scan mode flags (reuses -mqtt-broker for the ingest broker)
	flag.StringVar(&cfg.ScanSrcIP, "scan-src-ip", "192.168.35.10",
		"Scanner source IP (tcp-scan mode)")
	flag.StringVar(&cfg.ScanTargetSubnet, "scan-subnet", "192.168.20",
		"/24 prefix to sweep, e.g. 192.168.20 (tcp-scan mode)")
	flag.StringVar(&cfg.ScanPorts, "scan-ports", "23,2323",
		"Comma-separated destination ports to probe (tcp-scan mode)")
	flag.IntVar(&cfg.ScanRate, "scan-rate", 200,
		"Probe events per second (tcp-scan mode)")
	flag.IntVar(&cfg.ScanTargets, "scan-targets", 254,
		"Distinct victim hosts to sweep, 1–254 (tcp-scan mode)")
	flag.Float64Var(&cfg.ScanOpenRatio, "scan-open-ratio", 0.1,
		"Fraction of probes answered SYN-ACK (open); the rest RST (tcp-scan mode)")
	flag.DurationVar(&cfg.ScanDuration, "scan-duration", 30*time.Second,
		"How long the scan runs (tcp-scan mode)")

	// Telnet brute-force mode flags (reuses -mqtt-broker for the ingest broker)
	flag.StringVar(&cfg.TelnetSrcIP, "telnet-src-ip", "192.168.0.100",
		"Attacker IP (telnet-bf mode)")
	flag.StringVar(&cfg.TelnetVictimIP, "telnet-victim-ip", "192.168.20.19",
		"Victim IP (telnet-bf mode)")
	flag.IntVar(&cfg.TelnetAttemptsPerSec, "telnet-attempts", 5,
		"Login attempts (sessions) per second (telnet-bf mode)")
	flag.DurationVar(&cfg.TelnetDuration, "telnet-duration", 30*time.Second,
		"How long the brute force runs (telnet-bf mode)")

	// Common flags
	flag.StringVar(&cfg.LogFile, "log", "traffic.csv",
		"Output CSV file (dataset-compatible schema)")
	flag.BoolVar(&cfg.Verbose, "verbose", false,
		"Print per-packet debug lines to stdout")

	flag.Parse()

	if err := validateConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		flag.Usage()
		os.Exit(1)
	}
	explicitSeed := cfg.Seed != 0
	if cfg.Seed == 0 {
		cfg.Seed = time.Now().UnixNano()
	}
	log.Printf("Campaign seed: %d (explicit=%t)", cfg.Seed, explicitSeed)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Catch SIGINT / SIGTERM for clean shutdown.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	// mqtt-flood / mqtt-benign modes publish directly to the MQTT broker — no CSV logger.
	if cfg.Mode == "mqtt-flood" {
		runMQTTFlood(ctx, cancel, cfg, sig)
		return
	}
	if cfg.Mode == "mqtt-benign" {
		runMQTTBenign(ctx, cancel, cfg, sig)
		return
	}
	if cfg.Mode == "tcp-scan" {
		runTCPScan(ctx, cancel, cfg, sig)
		return
	}
	if cfg.Mode == "telnet-bf" {
		runTelnetBF(ctx, cancel, cfg, sig)
		return
	}

	l, err := logger.New(cfg.LogFile)
	if err != nil {
		log.Fatalf("Failed to open log file %q: %v", cfg.LogFile, err)
	}
	defer l.Close()

	switch cfg.Mode {
	case "normal":
		runNormal(ctx, cfg, l, sig)
	case "sensors":
		runSensors(ctx, cfg, l, sig)
	case "attack":
		runAttack(ctx, cancel, cfg, l, sig)
	case "chaos":
		runChaos(ctx, cancel, cfg, l, sig)
	}

	log.Printf("Done. %d packets written to %s", l.Count(), cfg.LogFile)
}

// runSensors starts only the sensor clients targeting an external CoAP server,
// then blocks until a signal is received. Used in Docker where the gateway is
// a separate container.
func runSensors(ctx context.Context, cfg *config.Config, l *logger.Logger, sig <-chan os.Signal) {
	log.Printf("Mode: sensors | server=%s:%d | sensors=%d | interval=%s | duration=%s | payload=%s | log=%s",
		cfg.ServerIP, cfg.ServerPort, cfg.NumSensors, cfg.SensorInterval,
		cfg.SensorDuration, cfg.CoAPPayloadProfile, cfg.LogFile)

	sensorCtx, stop := context.WithCancel(ctx)
	defer stop()
	var clients sync.WaitGroup
	opts := clientOpts(cfg)
	for i := 1; i <= cfg.NumSensors; i++ {
		id := i
		clients.Add(1)
		go func() {
			defer clients.Done()
			c := coap.NewClient(cfg.ServerIP, cfg.ServerPort, id, opts, l, cfg.Verbose)
			c.Run(sensorCtx, cfg.SensorInterval)
		}()
	}

	if cfg.SensorDuration > 0 {
		timer := time.NewTimer(cfg.SensorDuration)
		select {
		case <-timer.C:
			log.Println("Sensor campaign duration complete")
		case <-sig:
			if !timer.Stop() {
				<-timer.C
			}
			log.Println("Shutdown signal received")
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
		}
	} else {
		select {
		case <-sig:
			log.Println("Shutdown signal received")
		case <-ctx.Done():
		}
	}
	stop()
	clients.Wait()
}

// clientOpts builds the benign-realism options from the config.
func clientOpts(cfg *config.Config) coap.ClientOpts {
	return coap.ClientOpts{
		Seed:           cfg.Seed,
		PayloadProfile: cfg.CoAPPayloadProfile,
		JitterFrac:     cfg.SensorIntervalJitter,
		BurstProb:      cfg.BenignBurstProb,
		BurstMin:       cfg.BenignBurstMin,
		BurstMax:       cfg.BenignBurstMax,
	}
}

// runNormal starts the CoAP server and sensor clients, then blocks until a
// signal is received.
func runNormal(ctx context.Context, cfg *config.Config, l *logger.Logger, sig <-chan os.Signal) {
	log.Printf("Mode: normal | server=%s:%d | sensors=%d | interval=%s | payload=%s | log=%s",
		cfg.ServerIP, cfg.ServerPort, cfg.NumSensors, cfg.SensorInterval,
		cfg.CoAPPayloadProfile, cfg.LogFile)

	srv := coap.NewServer(cfg.ServerIP, cfg.ServerPort, l, cfg.Seed, cfg.Verbose)
	go func() {
		if err := srv.Start(ctx); err != nil {
			log.Printf("[Server] exited: %v", err)
		}
	}()

	// Brief pause so the server socket is ready before clients connect.
	time.Sleep(150 * time.Millisecond)

	opts := clientOpts(cfg)
	for i := 1; i <= cfg.NumSensors; i++ {
		id := i
		go func() {
			c := coap.NewClient(cfg.ServerIP, cfg.ServerPort, id, opts, l, cfg.Verbose)
			c.Run(ctx, cfg.SensorInterval)
		}()
	}

	<-sig
	log.Println("Shutdown signal received")
}

// runChaos runs an indefinite sequence of varied attack scenarios with random
// quiet periods in between. Runs until SIGINT/SIGTERM.
func runChaos(ctx context.Context, cancel context.CancelFunc,
	cfg *config.Config, l *logger.Logger, sig <-chan os.Signal) {

	log.Printf("Mode: chaos | victim=%s:%d | pause=%s–%s | log=%s",
		cfg.VictimIP, cfg.VictimPort, cfg.ChaosMinPause, cfg.ChaosMaxPause, cfg.LogFile)

	c := attack.NewChaos(cfg, l, cfg.Verbose)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Run(ctx)
	}()

	select {
	case <-done:
	case <-sig:
		log.Println("Shutdown signal received")
		cancel()
		<-done
	}
}

// runAttack runs the amplification burst for AttackDuration then returns.
func runAttack(ctx context.Context, cancel context.CancelFunc,
	cfg *config.Config, l *logger.Logger, sig <-chan os.Signal) {

	log.Printf("Mode: attack | victim=%s:%d | reflectors=%d | rate=%d pkt/s | duration=%s | log=%s",
		cfg.VictimIP, cfg.VictimPort, cfg.NumReflectors,
		cfg.AttackRate, cfg.AttackDuration, cfg.LogFile)

	// Wrap ctx with the attack duration so reflectors stop automatically.
	attackCtx, attackCancel := context.WithTimeout(ctx, cfg.AttackDuration)
	defer attackCancel()

	a := attack.New(cfg, l, cfg.Verbose)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.Run(attackCtx)
	}()

	select {
	case <-done:
		// Attack completed normally.
	case <-sig:
		log.Println("Shutdown signal received")
		cancel()
		<-done
	}
}

// runMQTTFlood connects to the MQTT broker and publishes simulated attack
// envelopes for the configured duration.
func runMQTTFlood(ctx context.Context, cancel context.CancelFunc,
	cfg *config.Config, sig <-chan os.Signal) {

	m := attack.NewMQTTFlood(cfg, cfg.Verbose)

	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := m.Run(ctx); err != nil {
			log.Printf("[MQTTFlood] Error: %v", err)
		}
	}()

	select {
	case <-done:
	case <-sig:
		log.Println("Shutdown signal received")
		cancel()
		<-done
	}

	log.Printf("Done. %d MQTT envelopes published", m.Sent())
}

// runMQTTBenign connects to the MQTT broker and publishes realistic benign
// pub/sub envelopes until the duration elapses or a signal is received.
func runMQTTBenign(ctx context.Context, cancel context.CancelFunc,
	cfg *config.Config, sig <-chan os.Signal) {

	m := attack.NewMQTTBenign(cfg, cfg.Verbose)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := m.Run(ctx); err != nil {
			log.Printf("[MQTTBenign] Error: %v", err)
		}
	}()
	select {
	case <-done:
	case <-sig:
		log.Println("Shutdown signal received")
		cancel()
		<-done
	}
	log.Printf("Done. %d MQTT envelopes published", m.Sent())
}

// runTCPScan connects to the MQTT broker and publishes simulated TCP/port-scan envelopes for the
// configured duration.
func runTCPScan(ctx context.Context, cancel context.CancelFunc,
	cfg *config.Config, sig <-chan os.Signal) {

	s := attack.NewTCPScan(cfg, cfg.Verbose)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Run(ctx); err != nil {
			log.Printf("[TCPScan] Error: %v", err)
		}
	}()
	select {
	case <-done:
	case <-sig:
		log.Println("Shutdown signal received")
		cancel()
		<-done
	}
	log.Printf("Done. %d TCP-scan envelopes published", s.Sent())
}

// runTelnetBF connects to the MQTT broker and publishes simulated Telnet brute-force envelopes for
// the configured duration.
func runTelnetBF(ctx context.Context, cancel context.CancelFunc,
	cfg *config.Config, sig <-chan os.Signal) {

	b := attack.NewTelnetBruteForce(cfg, cfg.Verbose)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := b.Run(ctx); err != nil {
			log.Printf("[TelnetBF] Error: %v", err)
		}
	}()
	select {
	case <-done:
	case <-sig:
		log.Println("Shutdown signal received")
		cancel()
		<-done
	}
	log.Printf("Done. %d Telnet-brute-force envelopes published", b.Sent())
}

func validateConfig(cfg *config.Config) error {
	switch cfg.Mode {
	case "normal", "sensors", "attack", "chaos", "mqtt-flood", "mqtt-benign", "tcp-scan", "telnet-bf":
	default:
		return fmt.Errorf("unknown mode %q — use 'normal', 'sensors', 'attack', 'chaos', 'mqtt-flood', 'mqtt-benign', 'tcp-scan', or 'telnet-bf'", cfg.Mode)
	}
	if (cfg.Mode == "normal" || cfg.Mode == "sensors") && cfg.NumSensors < 1 {
		return fmt.Errorf("-sensors must be ≥ 1")
	}
	if cfg.SensorDuration < 0 {
		return fmt.Errorf("-sensor-duration must be non-negative")
	}
	if cfg.Seed < 0 {
		return fmt.Errorf("-seed must be non-negative (0 selects a time-based seed)")
	}
	if (cfg.Mode == "attack" || cfg.Mode == "chaos") && cfg.NumReflectors < 1 {
		return fmt.Errorf("-reflectors must be ≥ 1")
	}
	if (cfg.Mode == "attack" || cfg.Mode == "chaos") && cfg.AttackRate < 1 {
		return fmt.Errorf("-rate must be ≥ 1")
	}
	if cfg.ServerPort < 1 || cfg.ServerPort > 65535 {
		return fmt.Errorf("-server-port must be in [1, 65535]")
	}
	if cfg.VictimPort < 1 || cfg.VictimPort > 65535 {
		return fmt.Errorf("-victim-port must be in [1, 65535]")
	}
	if cfg.CoAPPayloadProfile != "mixed" && cfg.CoAPPayloadProfile != "small" && cfg.CoAPPayloadProfile != "large" {
		return fmt.Errorf("-coap-payload-profile must be mixed, small, or large")
	}
	if cfg.MQTTMessageMix != "" && cfg.MQTTMessageMix != "connect-heavy" && cfg.MQTTMessageMix != "telemetry-mixed" {
		return fmt.Errorf("-mqtt-message-mix must be connect-heavy or telemetry-mixed")
	}
	if cfg.MQTTPayloadProfile != "" && cfg.MQTTPayloadProfile != "small" && cfg.MQTTPayloadProfile != "normal" && cfg.MQTTPayloadProfile != "large" {
		return fmt.Errorf("-mqtt-payload-profile must be small, normal, or large")
	}
	if math.IsNaN(cfg.MQTTTinyRatio) || math.IsInf(cfg.MQTTTinyRatio, 0) ||
		(cfg.MQTTTinyRatio != -1 && (cfg.MQTTTinyRatio < 0 || cfg.MQTTTinyRatio > 1)) {
		return fmt.Errorf("-mqtt-tiny-ratio must be in [0,1] when supplied")
	}
	if math.IsNaN(cfg.MQTTRateJitter) || math.IsInf(cfg.MQTTRateJitter, 0) ||
		cfg.MQTTRateJitter < 0 || cfg.MQTTRateJitter > 1 {
		return fmt.Errorf("-mqtt-rate-jitter must be in [0,1]")
	}
	if cfg.Mode == "mqtt-flood" {
		if cfg.MQTTAttackType != "dos" && cfg.MQTTAttackType != "malformed" {
			return fmt.Errorf("-mqtt-attack-type must be dos or malformed")
		}
		if cfg.MQTTDuration <= 0 {
			return fmt.Errorf("-mqtt-duration must be positive in mqtt-flood mode")
		}
	}
	if cfg.Mode == "mqtt-flood" || cfg.Mode == "mqtt-benign" {
		if cfg.MQTTClients < 1 {
			return fmt.Errorf("-mqtt-clients must be at least 1")
		}
		if cfg.MQTTRate < 1 {
			return fmt.Errorf("-mqtt-rate must be at least 1")
		}
		if cfg.MQTTMalformedRate < 1 {
			return fmt.Errorf("-mqtt-malformed-rate must be at least 1")
		}
	}
	return nil
}
