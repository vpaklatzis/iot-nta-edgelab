// Package sensors provides simulated IoT sensor readings that mimic
// realistic Raspberry Pi sensor behaviour over time.
package sensors

import (
	"fmt"
	"math"
	"math/rand"
	"strconv"
	"strings"
	"time"
)

const (
	// CampaignPayloadSegment is a reserved URI segment used by an explicit
	// small/large benign campaign to request an auditable response body length.
	CampaignPayloadSegment = "__nta_payload"
	MaxCampaignPayloadLen  = 1200
)

// Type identifies the kind of sensor being simulated.
type Type string

const (
	Temperature Type = "temperature" // °C
	Humidity    Type = "humidity"    // %RH
	Pressure    Type = "pressure"    // hPa
	Motion      Type = "motion"      // binary 0/1
)

// All returns all available sensor types.
func All() []Type {
	return []Type{Temperature, Humidity, Pressure, Motion}
}

type randomSource interface {
	Float64() float64
	Intn(int) int
}

type packageRandom struct{}

func (packageRandom) Float64() float64 { return rand.Float64() }
func (packageRandom) Intn(n int) int   { return rand.Intn(n) }

// Reading returns a realistic simulated value for the given sensor type.
// Values oscillate slowly over time to mimic real environmental changes.
func Reading(t Type) string {
	return reading(t, packageRandom{})
}

// ReadingRNG is Reading backed by a caller-owned deterministic stream.
func ReadingRNG(t Type, rng *rand.Rand) string {
	return reading(t, rng)
}

func reading(t Type, rng randomSource) string {
	now := float64(time.Now().Unix())
	switch t {
	case Temperature:
		// 18–28 °C, slow diurnal cycle + small noise
		base := 23.0 + 5.0*math.Sin(now/43200.0) // 12-hour period
		val := base + (rng.Float64()-0.5)*0.8
		return fmt.Sprintf("%.1f", val)

	case Humidity:
		// 40–70 %RH, inversely correlated with temperature
		base := 55.0 - 15.0*math.Sin(now/43200.0)
		val := base + (rng.Float64()-0.5)*3.0
		return fmt.Sprintf("%.1f", val)

	case Pressure:
		// 1005–1025 hPa, slow drift
		base := 1013.25 + 5.0*math.Sin(now/86400.0) // 24-hour period
		val := base + (rng.Float64()-0.5)*1.5
		return fmt.Sprintf("%.2f", val)

	case Motion:
		// ~10% chance of detecting motion
		if rng.Float64() < 0.1 {
			return "1"
		}
		return "0"

	default:
		return "0"
	}
}

// BulkReading returns a payload of roughly n bytes, used for legitimate bulk
// telemetry / firmware-chunk responses so benign payload sizes (and frame
// lengths) overlap the attack range instead of being trivially tiny.
func BulkReading(n int) string {
	return bulkReading(n, packageRandom{})
}

// BulkReadingRNG is BulkReading backed by a caller-owned deterministic stream.
func BulkReadingRNG(n int, rng *rand.Rand) string {
	return bulkReading(n, rng)
}

func bulkReading(n int, rng randomSource) string {
	if n < 1 {
		n = 1
	}
	var b strings.Builder
	for b.Len() < n {
		fmt.Fprintf(&b, "%d.%02d,", rng.Intn(1000), rng.Intn(100))
	}
	s := b.String()
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// ReadingByPath returns a sensor value based on a CoAP URI path string.
// Matches by keyword: /sensors/temperature, /sensors/hum, etc. Bulk/firmware
// paths return a large variable-size payload (benign high-volume episodes).
func ReadingByPath(path string) string {
	return readingByPath(path, packageRandom{})
}

// ReadingByPathRNG is ReadingByPath backed by a caller-owned deterministic stream.
func ReadingByPathRNG(path string, rng *rand.Rand) string {
	return readingByPath(path, rng)
}

func readingByPath(path string, rng randomSource) string {
	if n, ok := CampaignPayloadLength(path); ok {
		return strings.Repeat("x", n)
	}
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, "bulk"), strings.Contains(p, "firmware"), strings.Contains(p, "chunk"):
		return bulkReading(60+rng.Intn(1140), rng) // ~60–1200 bytes
	case strings.Contains(p, "temp"):
		return reading(Temperature, rng)
	case strings.Contains(p, "hum"):
		return reading(Humidity, rng)
	case strings.Contains(p, "press"):
		return reading(Pressure, rng)
	case strings.Contains(p, "motion"):
		return reading(Motion, rng)
	default:
		return reading(Temperature, rng)
	}
}

// CampaignPayloadLength parses /__nta_payload/N, rejecting malformed or
// unbounded requests. It is exported so compatible servers can implement the
// same narrow contract without changing ordinary sensor paths.
func CampaignPayloadLength(path string) (int, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) != 2 || parts[0] != CampaignPayloadSegment {
		return 0, false
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil || n < 1 || n > MaxCampaignPayloadLen {
		return 0, false
	}
	return n, true
}

// TypeFromIndex returns a sensor type cycling through all types.
// Used to assign a deterministic type to each sensor by its 0-based index.
func TypeFromIndex(i int) Type {
	return All()[i%len(All())]
}
