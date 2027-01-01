package geo

import (
	"math"
	"testing"
)

func TestDistanceKm(t *testing.T) {
	t.Parallel()
	// New York to Tokyo is roughly 10,850 km.
	d := DistanceKm(40.7128, -74.0060, 35.6762, 139.6503)
	if d < 10000 || d > 11500 {
		t.Fatalf("NY-Tokyo distance %.1f km out of expected range", d)
	}
	if DistanceKm(0, 0, 0, 0) != 0 {
		t.Fatal("zero distance expected")
	}
}

func TestSpeedKmh(t *testing.T) {
	t.Parallel()
	if SpeedKmh(100, 3600) != 100 {
		t.Fatalf("got %f", SpeedKmh(100, 3600))
	}
	if !math.IsInf(SpeedKmh(10, 0), 1) {
		t.Fatal("expected +Inf for zero duration with distance")
	}
	if SpeedKmh(0, 0) != 0 {
		t.Fatal("expected 0")
	}
}
