package ddos

import "time"

// breachWindow tracks recent DDoS breach ticks in a fixed-size ring buffer.
// When sustainWindow <= sustainDuration, size == required (strict consecutive ticks).
// When sustainWindow > sustainDuration, size > required (K-of-M sliding window to catch pulse-wave attacks).
type breachWindow struct {
	slots      []bool
	head       int
	count      int
	hits       int
	required   int
	lastReason string
}

func newBreachWindow(checkInterval, sustainDuration, sustainWindow time.Duration) *breachWindow {
	if checkInterval <= 0 {
		checkInterval = 5 * time.Second
	}
	if sustainDuration <= 0 {
		sustainDuration = checkInterval
	}
	required := int((sustainDuration + checkInterval - 1) / checkInterval)
	if required < 1 {
		required = 1
	}

	size := required
	if sustainWindow > sustainDuration {
		size = int((sustainWindow + checkInterval - 1) / checkInterval)
		if size < required {
			size = required
		}
	}

	return &breachWindow{
		slots:    make([]bool, size),
		required: required,
	}
}

// Record pushes one tick's evaluation result and reports whether required hits have been reached.
func (w *breachWindow) Record(breached bool, reason string) (triggered bool, hits, size int, lastReason string) {
	size = len(w.slots)
	if size == 0 {
		return false, 0, 0, ""
	}
	if w.count == size {
		if w.slots[w.head] {
			w.hits--
		}
	} else {
		w.count++
	}
	w.slots[w.head] = breached
	w.head = (w.head + 1) % size
	if breached {
		w.hits++
		if reason != "" {
			w.lastReason = reason
		}
	} else if w.hits == 0 {
		w.lastReason = ""
	}
	return breached && w.hits >= w.required, w.hits, size, w.lastReason
}

// Hits returns the number of breached ticks currently inside the window.
func (w *breachWindow) Hits() int {
	return w.hits
}

// Size returns the sliding window length in ticks.
func (w *breachWindow) Size() int {
	return len(w.slots)
}

// Required returns the number of hits needed to trigger an action.
func (w *breachWindow) Required() int {
	return w.required
}

// Reset clears all recorded ticks in the window.
func (w *breachWindow) Reset() {
	for i := range w.slots {
		w.slots[i] = false
	}
	w.head = 0
	w.count = 0
	w.hits = 0
	w.lastReason = ""
}
