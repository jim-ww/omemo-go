package omemo

import (
	"sync"
	"testing"
)

// TestLockDevice: a device's lock excludes, and is gone once nobody has it.
func TestLockDevice(t *testing.T) {
	m := &Manager{locks: make(map[Device]*deviceLock)}
	dev := Device{JID: "alice@example.com", ID: 1}
	n := 0
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			defer m.lockDevice(dev)()
			n++
		})
	}
	wg.Wait()
	if n != 50 {
		t.Errorf("n = %d, want 50", n)
	}
	if len(m.locks) != 0 {
		t.Errorf("%d locks kept, want none", len(m.locks))
	}
}
