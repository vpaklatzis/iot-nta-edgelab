// Package attack — chaos mode.
//
// Chaos runs an indefinite sequence of varied CoAP Amplification scenarios
// with random pauses in between. Each scenario exercises a different traffic
// pattern so the downstream LLM classifier encounters a range of intensities,
// durations, and burst shapes rather than a single flat flood.
package attack

import (
	"context"
	"log"
	"math/rand"
	"time"

	"coap-iot-simulator/internal/config"
	"coap-iot-simulator/internal/logger"
	"coap-iot-simulator/internal/rngutil"
)

// step is a single burst within a scenario. PauseAfter (if > 0) inserts a
// quiet period before the next step — used by multi-step scenarios like
// micro-pulses and ramp-up.
type step struct {
	Rate       int
	Duration   time.Duration
	Reflectors int
	SourcePool int // distinct source IPs (0 => Reflectors); low values = few-source attacks
	PauseAfter time.Duration
}

// scenario describes an attack pattern composed of one or more steps.
type scenario struct {
	Name  string
	Steps []step
}

// scenarios is the pool of attack patterns the chaos runner picks from.
// Each is designed to produce a distinct traffic signature that the LLM
// classifier must handle:
//
//   - probe:        low rate, short — tests detection at the sensitivity edge
//   - short-burst:  medium rate, short — typical small-scale attack
//   - full-flood:   high rate, long — classic high-confidence detection
//   - sustained:    medium rate, very long — tests repeated classification windows
//   - ramp-up:      escalating rate — tests detection of gradual onset
//   - micro-pulses: repeated short bursts with gaps — tests intermittent patterns
//   - slow-drain:   low rate, very long — tests sustained low-intensity detection
var scenarios = []scenario{
	{
		Name: "probe",
		Steps: []step{
			{Rate: 500, Duration: 3 * time.Second, Reflectors: 2},
		},
	},
	{
		Name: "short-burst",
		Steps: []step{
			{Rate: 8000, Duration: 5 * time.Second, Reflectors: 5},
		},
	},
	{
		Name: "full-flood",
		Steps: []step{
			{Rate: 18000, Duration: 15 * time.Second, Reflectors: 10},
		},
	},
	{
		Name: "sustained",
		Steps: []step{
			{Rate: 5000, Duration: 30 * time.Second, Reflectors: 5},
		},
	},
	{
		Name: "ramp-up",
		Steps: []step{
			{Rate: 1000, Duration: 3 * time.Second, Reflectors: 2},
			{Rate: 4000, Duration: 3 * time.Second, Reflectors: 4},
			{Rate: 8000, Duration: 3 * time.Second, Reflectors: 6},
			{Rate: 15000, Duration: 6 * time.Second, Reflectors: 10},
		},
	},
	{
		Name: "micro-pulses",
		Steps: []step{
			{Rate: 15000, Duration: 2 * time.Second, Reflectors: 10, PauseAfter: 3 * time.Second},
			{Rate: 15000, Duration: 2 * time.Second, Reflectors: 10, PauseAfter: 3 * time.Second},
			{Rate: 15000, Duration: 2 * time.Second, Reflectors: 10},
		},
	},
	{
		Name: "slow-drain",
		Steps: []step{
			{Rate: 2000, Duration: 45 * time.Second, Reflectors: 3},
		},
	},
	// ── Hardening scenarios: per-window packet counts and source cardinality that
	// OVERLAP benign traffic, so volume/cardinality alone cannot separate the
	// classes. The reflection asymmetry (responses to one victim, no requests)
	// stays the only invariant. ───────────────────────────────────────────────
	{
		Name: "single-reflector", // classic 1-source amp at modest rate (kills "many sources => attack")
		Steps: []step{
			{Rate: 40, Duration: 20 * time.Second, Reflectors: 1, SourcePool: 1},
		},
	},
	{
		Name: "low-slow-probe", // ~16 pkt/window — squarely in benign's range
		Steps: []step{
			{Rate: 8, Duration: 30 * time.Second, Reflectors: 4, SourcePool: 4},
		},
	},
	{
		Name: "stealth-drain", // low rate, few sources, long
		Steps: []step{
			{Rate: 20, Duration: 45 * time.Second, Reflectors: 8, SourcePool: 2},
		},
	},
	{
		Name: "trickle", // ~24 pkt/window from a small pool
		Steps: []step{
			{Rate: 12, Duration: 30 * time.Second, Reflectors: 3, SourcePool: 3},
		},
	},
}

// Chaos runs an infinite loop of randomly selected attack scenarios separated
// by random quiet periods. It stops when ctx is cancelled (SIGINT/SIGTERM).
type Chaos struct {
	cfg     *config.Config
	log     *logger.Logger
	verbose bool
	rng     *rand.Rand
	burstID uint64
}

// NewChaos returns a Chaos runner ready to call Run.
func NewChaos(cfg *config.Config, l *logger.Logger, verbose bool) *Chaos {
	return &Chaos{
		cfg: cfg, log: l, verbose: verbose,
		rng: rand.New(rand.NewSource(rngutil.DeriveSeed(cfg.Seed, 500))),
	}
}

// Run picks scenarios at random and executes them until ctx is cancelled.
func (c *Chaos) Run(ctx context.Context) error {
	round := 0
	for {
		s := scenarios[c.rng.Intn(len(scenarios))]
		round++

		log.Printf("[Chaos] ── Round %d: %s (%d step(s)) ──────────────────────",
			round, s.Name, len(s.Steps))

		if err := c.runScenario(ctx, s); err != nil {
			return nil // context cancelled
		}

		// Random pause between scenarios.
		pause := c.randomPause()
		log.Printf("[Chaos] Quiet period: %s", pause)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}
	}
}

// runScenario executes every step in a scenario sequentially.
func (c *Chaos) runScenario(ctx context.Context, s scenario) error {
	for i, st := range s.Steps {
		log.Printf("[Chaos]   Step %d/%d: %d pkt/s, %d reflectors, %s",
			i+1, len(s.Steps), st.Rate, st.Reflectors, st.Duration)

		// Build a temporary config for this step.
		stepCfg := *c.cfg
		stepCfg.AttackRate = st.Rate
		stepCfg.NumReflectors = st.Reflectors
		stepCfg.SourcePoolSize = st.SourcePool
		stepCfg.AttackDuration = st.Duration
		c.burstID++
		stepCfg.Seed = rngutil.DeriveSeed(c.cfg.Seed, 500+c.burstID)

		burstCtx, burstCancel := context.WithTimeout(ctx, st.Duration)
		amp := New(&stepCfg, c.log, c.verbose)
		_ = amp.Run(burstCtx)
		burstCancel()

		// Check for cancellation before intra-scenario pause.
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if st.PauseAfter > 0 {
			log.Printf("[Chaos]   Intra-scenario pause: %s", st.PauseAfter)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(st.PauseAfter):
			}
		}
	}
	return nil
}

// randomPause returns a random duration between ChaosMinPause and ChaosMaxPause.
func (c *Chaos) randomPause() time.Duration {
	min := c.cfg.ChaosMinPause
	max := c.cfg.ChaosMaxPause
	delta := max - min
	if delta <= 0 {
		return min
	}
	return min + time.Duration(c.rng.Int63n(int64(delta)))
}
