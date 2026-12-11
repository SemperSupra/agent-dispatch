package main

import (
	"errors"
	"flag"
)

// A pinned observation distinguishes reruns that share one GitHub run ID.
// The expected values come from the caller's independent assignment record.
type runPin struct {
	sourceSHA string
	attempt   string
}

func addRunPinFlags(flags *flag.FlagSet) *runPin {
	pin := &runPin{}
	flags.StringVar(&pin.sourceSHA, "source-sha", "", "expected exact source SHA (requires --run-attempt and --run-id)")
	flags.StringVar(&pin.attempt, "run-attempt", "", "expected native run attempt (requires --source-sha and --run-id)")
	return pin
}

func (pin runPin) validateFlags(flags *flag.FlagSet, runID string) error {
	if flags.NArg() != 0 {
		return errors.New("UNEXPECTED_POSITIONAL_ARGUMENT")
	}
	requested := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "source-sha" || f.Name == "run-attempt" {
			requested = true
		}
	})
	if requested && (!hex40.MatchString(pin.sourceSHA) || !digits.MatchString(pin.attempt) || !digits.MatchString(runID)) {
		return errors.New("RUN_PIN_REQUIRES_VALID_RUN_ID_SOURCE_SHA_AND_ATTEMPT")
	}
	return nil
}

func (pin runPin) check(sourceSHA, attempt string) error {
	if !pin.enabled() {
		return nil
	}
	if sourceSHA != pin.sourceSHA {
		return errors.New("RUN_SOURCE_SHA_MISMATCH")
	}
	if attempt != pin.attempt {
		return errors.New("RUN_ATTEMPT_MISMATCH")
	}
	return nil
}

func (pin runPin) enabled() bool {
	return pin != (runPin{})
}
