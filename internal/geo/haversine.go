// Package geo computes great-circle distance for impossible-travel checks.
package geo

import "math"

const earthRadiusKm = 6371.0

// DistanceKm returns the haversine distance between two WGS84 points.
func DistanceKm(lat1, lon1, lat2, lon2 float64) float64 {
	φ1 := lat1 * math.Pi / 180
	φ2 := lat2 * math.Pi / 180
	Δφ := (lat2 - lat1) * math.Pi / 180
	Δλ := (lon2 - lon1) * math.Pi / 180

	a := math.Sin(Δφ/2)*math.Sin(Δφ/2) +
		math.Cos(φ1)*math.Cos(φ2)*math.Sin(Δλ/2)*math.Sin(Δλ/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return earthRadiusKm * c
}

// SpeedKmh returns implied speed. A non-positive duration yields +Inf when
// distance is positive, otherwise 0.
func SpeedKmh(distanceKm float64, dtSeconds float64) float64 {
	if dtSeconds <= 0 {
		if distanceKm > 0 {
			return math.Inf(1)
		}
		return 0
	}
	return distanceKm / (dtSeconds / 3600)
}
