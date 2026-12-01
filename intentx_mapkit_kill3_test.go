package pca

import (
	"strings"
	"testing"
)

// A prior-mix cell probability above 1 is refused.
func TestK2xMkPriorMixRefusesAProbabilityAboveOne(t *testing.T) {
	_, err := ixTry(func() any {
		ixMkPriorMixOf(map[string]any{"beta": 0.5, "cells": []any{map[string]any{"verb": "v", "cell": 0.0, "q": 1.5}}})
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "priorMix cells need q in [0, 1]") {
		t.Fatalf("got %v", err)
	}
}

// A learner not built through createLearner has no serialisable parameters; both the helper and the emitter refuse it.
func TestK2xMkEmitRefusesALearnerWithoutParameters(t *testing.T) {
	want := "build the learner with createLearner() so its parameters are serialisable"
	_, err := ixTry(func() any { return ixMkLearnerOptionsOf(&IntentLearner{}) })
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("options: %v", err)
	}
	m, err := IntentEmitMap(&IntentLearner{}, "ref")
	if err == nil || m != nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("emit: %v %v", m, err)
	}
}

func TestK2xMkMapLearnerOptionsReturnsItsFailure(t *testing.T) {
	out, err := IntentMapLearnerOptions(map[string]any{})
	if err == nil || out != nil {
		t.Fatalf("got %v %v", out, err)
	}
}
