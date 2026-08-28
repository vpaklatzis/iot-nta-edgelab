// Package rngutil derives independent deterministic pseudo-random streams from
// one campaign seed. A stream must be owned by one goroutine; math/rand.Rand is
// intentionally not shared concurrently.
package rngutil

// DeriveSeed uses SplitMix64 mixing so adjacent stream IDs do not produce
// closely related math/rand streams.
func DeriveSeed(base int64, stream uint64) int64 {
	z := uint64(base) + 0x9e3779b97f4a7c15*(stream+1)
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z ^= z >> 31
	return int64(z)
}
