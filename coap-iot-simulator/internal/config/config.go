// Package config holds the runtime configuration for the simulator.
package config

import "time"

// Config carries all parameters parsed from CLI flags.
type Config struct {
	// Seed is the resolved process seed shared by every simulator mode. The CLI
	// treats zero as "choose and log a time-based seed"; library callers should
	// set it explicitly when reproducible campaign content is required.
	Seed int64

	// Mode selects the simulation scenario: "normal", "sensors", "attack", or "chaos".
	Mode string

	// Normal-mode settings
	ServerIP       string        // IP the CoAP server listens on
	ServerPort     int           // UDP port (default 5683)
	NumSensors     int           // Number of simulated Raspberry Pi sensor clients
	SensorInterval time.Duration // How often each sensor sends a request
	SensorDuration time.Duration // Finite sensors-only campaign duration; zero keeps legacy indefinite mode

	// Attack-mode settings (also used as defaults/maximums by chaos mode)
	VictimIP       string        // IP of the simulated victim device
	VictimPort     int           // Victim's CoAP port (default 5683)
	NumReflectors  int           // Number of concurrent reflector goroutines
	AttackRate     int           // Total packets per second across all reflectors
	AttackDuration time.Duration // How long the attack burst lasts

	// Chaos-mode settings
	ChaosMinPause time.Duration // Minimum quiet period between scenarios
	ChaosMaxPause time.Duration // Maximum quiet period between scenarios

	// Benign realism (Track 1: break "low volume / fixed cadence => benign")
	SensorIntervalJitter float64 // fractional jitter on the poll interval, e.g. 0.3 = ±30%
	BenignBurstProb      float64 // per-tick probability a client fires a legitimate bulk/firmware burst
	BenignBurstMin       int     // min request/response pairs in a benign burst
	BenignBurstMax       int     // max request/response pairs in a benign burst

	// Attack realism (Track 2: break "high rate / many sources => attack")
	AttackRateJitter float64 // fractional jitter on the attack inter-packet interval
	PacketLossProb   float64 // probability a reflector skips a send (models packet loss / variable rate)
	SourcePoolSize   int     // CSV/log metadata only: distinct reflector source IPs (live gateway sees
	//                             the container IP and real OS UDP sockets; use reflector/sensor campaigns
	//                             and audit achieved visible-port diversity instead)
	AmpDecoyRatio float64 // paired-decoy evasion: fraction of reflected responses preceded by a small
	//                          spoofed GET (the request leg) so windows show matched REQ/RESP pairs that
	//                          mask the unsolicited-response asymmetry. 0 => off (one-sided flood); 1 => one GET per response.
	AmpObserve bool // RFC 7641 Observe amplification: each reflector sends one genuine Observe REGISTRATION
	//                        (GET, Observe=0) then streams 2.05 NOTIFICATIONS (Observe=seq). One real request => many
	//                        solicited responses, the documented variant where the responses are genuinely solicited.

	// MQTT flood mode settings
	MQTTBroker        string // MQTT broker URL (e.g. "tcp://mosquitto:1883")
	MQTTAttackType    string // Attack scenario: dos, malformed (the combined8 MQTT classes)
	MQTTClients       int    // Number of concurrent MQTT client goroutines
	MQTTRate          int    // Target packets per second (aggregate)
	MQTTMalformedRate int    // Aggregate pkts/s for the "malformed" scenario — kept in the NORMAL
	//                              rate band (<53) so it presents as rate=NORMAL + tiny=HIGH, matching
	//                              MQTTEEB-D Malformed (median ~33 pkt/s); DoS keeps the high MQTTRate.
	MQTTDuration time.Duration // How long the attack runs
	// Optional campaign-profile overrides. Empty message/payload values retain
	// the legacy mode-specific profiles (attack=CONNECT-heavy/small,
	// benign=telemetry-mixed/normal). A negative tiny ratio retains the legacy
	// label-specific value (0.6 for malformed, zero otherwise). Explicit
	// payload campaigns use bounded single-segment lengths and a deterministic
	// tiny quota; omitted payload profiles retain the historical RNG path.
	MQTTMessageMix     string
	MQTTPayloadProfile string
	MQTTTinyRatio      float64
	MQTTRateJitter     float64
	MQTTRateJitterSet  bool // distinguishes an explicit 0 from the benign legacy default (0.3)

	// CoAPPayloadProfile controls response sizes in attack, normal, and sensors
	// modes. "mixed" preserves each mode's historical behavior; explicit small
	// or large sensor campaigns encode a bounded deterministic size request that
	// a compatible gateway/server returns. Source-port diversity remains tied to
	// real reflector/client sockets, not synthetic metadata.
	CoAPPayloadProfile string

	// TCP / network scan mode settings (tcp-scan): one source SYN-probing many victims (masscan /
	// Mirai telnet sweep). Published as synthetic TCP envelopes to the dashboard ingest topic, reusing
	// -mqtt-broker. Signature: fan-out to many hosts, SYN-only probes, no payload.
	ScanSrcIP        string        // scanner source IP
	ScanTargetSubnet string        // /24 prefix to sweep, e.g. "192.168.20" (hosts .1–.ScanTargets)
	ScanPorts        string        // comma-separated destination ports, e.g. "23,2323"
	ScanRate         int           // probe events per second
	ScanTargets      int           // distinct victim hosts to sweep (1–254; 0 => 254)
	ScanOpenRatio    float64       // fraction of probes answered SYN-ACK (open); the rest RST (closed)
	ScanDuration     time.Duration // how long the scan runs

	// Telnet brute-force mode settings (telnet-bf): one attacker hammering one victim on TCP/23 with
	// repeated login sessions (SYN/SYN-ACK/ACK/PSH-Telnet creds/FIN), each from a new ephemeral port.
	TelnetSrcIP          string        // attacker (Mirai loader) IP
	TelnetVictimIP       string        // victim IP
	TelnetAttemptsPerSec int           // login attempts (sessions) per second
	TelnetDuration       time.Duration // how long the brute force runs

	// Output
	LogFile string // Path for the output CSV (matches dataset schema)
	Verbose bool   // Print per-packet debug lines to stdout
}
