package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

// lweRefused reports what the core says about ot kind "lwe": true when it refuses for lack of the library.
func lweRefused() (refused bool) {
	defer func() {
		if recover() != nil { // past the kind check, on a nil mesh
			refused = false
		}
	}()
	_, err := pca.MpcRunOtSender(nil, 0, "lwe", 1)
	return err != nil && strings.Contains(err.Error(), "endemic-LWE")
}

// run registers the library with the core before it runs the command.
func TestKillRunRegistersTheLibrary(t *testing.T) {
	pca.MpcRegisterLweOt(nil)
	if !lweRefused() {
		t.Fatal("precondition: lwe must be refused without a library")
	}
	run([]string{"pca-mpc-party", "keygen"})
	if lweRefused() {
		t.Fatal("run did not register the library")
	}
}

// main exits with run's status.
func TestKillMainExitsWithTheStatus(t *testing.T) {
	if os.Getenv("PCA_PARTY_MAIN_CHILD") == "1" {
		os.Args = []string{"pca-mpc-party", "keygen"}
		main()
		os.Exit(77) // main returned instead of exiting
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestKillMainExitsWithTheStatus$")
	cmd.Env = append(os.Environ(), "PCA_PARTY_MAIN_CHILD=1")
	err := cmd.Run()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("want exit status 2, got %v", err)
	}
}
