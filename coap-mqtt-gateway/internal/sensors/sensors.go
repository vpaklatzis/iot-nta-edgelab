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
	// CampaignPayloadSegment is a reserved, bounded live-campaign URI. The
	// simulator chooses N deterministically from its campaign seed/profile.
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

// Reading returns a realistic simulated value for the given sensor type.
// Values oscillate slowly over time to mimic real environmental changes.
func Reading(t Type) string {
	now := float64(time.Now().Unix())
	switch t {
	case Temperature:
		base := 23.0 + 5.0*math.Sin(now/43200.0)
		val := base + (rand.Float64()-0.5)*0.8
		return fmt.Sprintf("%.1f", val)

	case Humidity:
		base := 55.0 - 15.0*math.Sin(now/43200.0)
		val := base + (rand.Float64()-0.5)*3.0
		return fmt.Sprintf("%.1f", val)

	case Pressure:
		base := 1013.25 + 5.0*math.Sin(now/86400.0)
		val := base + (rand.Float64()-0.5)*1.5
		return fmt.Sprintf("%.2f", val)

	case Motion:
		if rand.Float64() < 0.1 {
			return "1"
		}
		return "0"

	default:
		return "0"
	}
}

// ReadingByPath returns a sensor value based on a CoAP URI path string.
// Matches by keyword: /sensors/temperature, /sensors/hum, etc.
func ReadingByPath(path string) string {
	if n, ok := CampaignPayloadLength(path); ok {
		return strings.Repeat("x", n)
	}
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, "temp"):
		return Reading(Temperature)
	case strings.Contains(p, "hum"):
		return Reading(Humidity)
	case strings.Contains(p, "press"):
		return Reading(Pressure)
	case strings.Contains(p, "motion"):
		return Reading(Motion)
	default:
		return Reading(Temperature)
	}
}

// CampaignPayloadLength parses /__nta_payload/N. Ordinary/legacy paths do not
// match, and malformed or oversized requests fall through to existing sensor
// behavior instead of allocating an attacker-controlled response.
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
