package store

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

// Deploys finish in background goroutines and record their status
// concurrently. Writers must wait for the lock instead of failing with
// SQLITE_BUSY (the error is not surfaced, which left deployments stuck in
// "building").
func TestConcurrentWritesDoNotFail(t *testing.T) {
	var key [32]byte
	s, err := NewStore(filepath.Join(t.TempDir(), "openberth.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.CreateUser(&User{ID: "u1", Name: "u1", APIKey: "sc_u1", Role: "user"})
	for i := 0; i < 8; i++ {
		s.CreateDeployment(&Deployment{ID: fmt.Sprintf("d%d", i), UserID: "u1", Name: "x", Subdomain: fmt.Sprintf("s%d", i), Status: "building", EnvJSON: "{}"})
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8*50)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if err := s.UpdateDeploymentRunning(fmt.Sprintf("d%d", i), "cid", 1000+j); err != nil {
					errs <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	n := 0
	var first error
	for err := range errs {
		if first == nil {
			first = err
		}
		n++
	}
	if n > 0 {
		t.Fatalf("%d concurrent writes failed, e.g.: %v", n, first)
	}
}
