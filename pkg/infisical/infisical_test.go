package infisical

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
)

func capture(t *testing.T) (*bytes.Buffer, *[]string) {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	var exits []string
	prev := exit
	exit = func(msg string) { exits = append(exits, msg) }
	t.Cleanup(func() { log.SetOutput(nil); exit = prev })
	return &buf, &exits
}

func TestReport_SuccessIsLoggedAsSuccess(t *testing.T) {
	buf, exits := capture(t)
	if !report("step", nil) {
		t.Fatal("report(nil) = false")
	}
	if !strings.Contains(buf.String(), "step: ok") || len(*exits) != 0 {
		t.Errorf("log = %q exits = %v", buf.String(), *exits)
	}
}

// The bug this fixes: a failed login or secret load used to be followed by "...successful".
func TestReport_FailureIsNeverLoggedAsSuccess(t *testing.T) {
	buf, exits := capture(t)
	t.Setenv("INFISICAL_REQUIRED", "")
	t.Setenv("INFISICAL.REQUIRED", "")
	if report("universal-auth login", errors.New("401 Invalid credentials")) {
		t.Fatal("report(err) = true")
	}
	out := buf.String()
	if !strings.Contains(out, "FAILED") || !strings.Contains(out, "401 Invalid credentials") || strings.Contains(out, ": ok") {
		t.Errorf("log = %q, want a plain failure and no success line", out)
	}
	if len(*exits) != 0 {
		t.Errorf("a failure must not stop the process unless INFISICAL_REQUIRED is set: %v", *exits)
	}
}

func TestReport_RequiredStopsTheProcess(t *testing.T) {
	for _, v := range []string{"true", "1"} {
		_, exits := capture(t)
		t.Setenv("INFISICAL_REQUIRED", v)
		report("load secrets from /", errors.New("Token missing"))
		if len(*exits) != 1 || !strings.Contains((*exits)[0], "not starting without secrets") {
			t.Errorf("INFISICAL_REQUIRED=%q: exits = %v, want one", v, *exits)
		}
	}
	for _, v := range []string{"false", "no", "0", ""} {
		_, exits := capture(t)
		t.Setenv("INFISICAL_REQUIRED", v)
		report("load secrets from /", errors.New("Token missing"))
		if len(*exits) != 0 {
			t.Errorf("INFISICAL_REQUIRED=%q stopped the process", v)
		}
	}
}
