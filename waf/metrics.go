package waf

import (
	"math"
	"math/rand"
)

// collector is one telemetry group in the metrics array. The first string is
// the key used in the signal's metrics map, the second is the numeric id the
// verifier expects in the metrics array.
type collector struct {
	name string
	mid  string
	lo   float64
	hi   float64
}

// The ranges are the ones observed in challenge.js: cheap collectors finish in
// under a millisecond, canvas costs the most, and everything is rounded to a
// tenth before it is reported.
var collectors = []collector{
	{"fp2", "100", 0.4, 3.2},
	{"browser", "101", 0.1, 1.1},
	{"capabilities", "102", 2.1, 8.1},
	{"gpu", "103", 3.1, 12.1},
	{"dnt", "104", 0.0, 1.0},
	{"math", "105", 0.0, 1.0},
	{"screen", "106", 0.0, 1.0},
	{"navigator", "107", 0.0, 1.0},
	{"auto", "108", 0.0, 1.0},
	{"stealth", "undefined", 1.1, 4.1},
	{"subtle", "110", 0.0, 1.0},
	{"canvas", "111", 85.0, 205.0},
	{"formdetector", "112", 0.0, 3.1},
	{"be", "undefined", 0.0, 1.0},
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

// buildMetrics returns the metrics array and the floored map that goes into the
// signal body. hasToken flips metric 7 from 0 to 1 on the second round.
func buildMetrics(rng *rand.Rand, hasToken bool) ([]metric, map[string]int) {
	values := make([]float64, len(collectors))
	fp := make(map[string]int, len(collectors))
	var sum float64

	for i, c := range collectors {
		v := round1(c.lo + rng.Float64()*(c.hi-c.lo))
		values[i] = v
		fp[c.name] = int(math.Floor(v))
		sum += v
	}

	// These aggregate entries are not independent measurements. num3 is the
	// sum of every collector plus two fixed costs, num6 the total including
	// the two trailing costs, so the arithmetic has to match what the page
	// produces or the signal looks fabricated.
	num1 := round1(0.5 + rng.Float64()*2.5)
	num2 := round1(2.0 + rng.Float64()*6.0)
	num3 := round1(sum + num1 + num2 + round1(2.0+rng.Float64()*4.0)*10)
	num4 := round1(2.0 + rng.Float64()*6.0)
	num5 := round1(0.1 + rng.Float64()*0.9)
	num6 := round1(num3 + num4 + num5)

	ms := make([]metric, 0, len(collectors)+9)
	ms = append(ms, metric{Name: "2", Value: num1, Unit: "2"})
	for i, c := range collectors {
		ms = append(ms, metric{Name: c.mid, Value: values[i], Unit: "2"})
	}
	ms = append(ms,
		metric{Name: "3", Value: num2, Unit: "2"},
		metric{Name: "7", Value: boolInt(hasToken), Unit: "4"},
		metric{Name: "1", Value: num3, Unit: "2"},
		metric{Name: "4", Value: num4, Unit: "2"},
		metric{Name: "5", Value: num5, Unit: "2"},
		metric{Name: "6", Value: num6, Unit: "2"},
		metric{Name: "8", Value: 1, Unit: "4"},
	)
	return ms, fp
}

// addTimingMetrics appends the three entries the page adds after running the
// collectors. They are never present in a first-round payload built by a cold
// browser, so they are added here instead of in buildMetrics.
func addTimingMetrics(ms []metric, rng *rand.Rand) []metric {
	return append(ms,
		metric{Name: "SignalAcquisitionTime", Value: 50 + rng.Float64()*100, Unit: "Milliseconds"},
		metric{Name: "InputsApiLatency", Value: 100 + rng.Float64()*200, Unit: "Milliseconds"},
		metric{Name: "ChallengeExpiredRetryBucket", Value: 1, Unit: "2"},
	)
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
