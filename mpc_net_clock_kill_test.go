package pca

import (
	"testing"
	"time"
)

func TestP1xManualClockFiresEarliestDueFirstAndStepsTime(t *testing.T) {
	c := NewMpcManualClock()
	start := c.Now()
	var order []string
	var seen []time.Duration
	// created later-due first, so creation order is the opposite of due order
	c.AfterFunc(20*time.Millisecond, func() {
		order = append(order, "late")
		seen = append(seen, c.Now().Sub(start))
	})
	c.AfterFunc(10*time.Millisecond, func() {
		order = append(order, "early")
		seen = append(seen, c.Now().Sub(start))
	})
	c.Advance(30 * time.Millisecond)
	if len(order) != 2 || order[0] != "early" || order[1] != "late" {
		t.Fatalf("fire order %v", order)
	}
	// while a timer runs, the clock reads that timer's due time, not the start or the target
	if seen[0] != 10*time.Millisecond || seen[1] != 20*time.Millisecond {
		t.Fatalf("clock during fire %v", seen)
	}
	if got := c.Now().Sub(start); got != 30*time.Millisecond {
		t.Fatalf("after advance %v", got)
	}
	if c.Pending() != 0 {
		t.Fatalf("pending %d", c.Pending())
	}
}

func TestP1xManualClockEqualDueFiresInCreationOrder(t *testing.T) {
	c := NewMpcManualClock()
	var order []int
	for i := 1; i <= 3; i++ {
		i := i
		c.AfterFunc(5*time.Millisecond, func() { order = append(order, i) })
	}
	c.Advance(5 * time.Millisecond)
	if len(order) != 3 || order[0] != 1 || order[1] != 2 || order[2] != 3 {
		t.Fatalf("order %v", order)
	}
}
