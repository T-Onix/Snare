package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintHelpKeepsPanelWithinWidth(t *testing.T) {
	var out bytes.Buffer
	PrintHelp(&out, Help{
		Title:     "SNARE",
		Tagline:   "Test",
		Usage:     "snare [OPTIONS]",
		InputNote: "At least one input is required: -d URL, -f FILE, or stdin",
		Options: []HelpOption{
			{Flag: "-d", Meta: "TEXT", Description: "Single target domain or URL"},
			{Flag: "-no-banner", Description: "Disable the startup ASCII banner"},
			{Flag: "-h, --help", Description: "Show this message and exit"},
		},
		Footer: []string{"* required"},
	})

	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) < 8 {
		t.Fatalf("help output is unexpectedly short: %q", out.String())
	}
	panelWidth := 0
	for i, line := range lines {
		width := visibleLength(line)
		if width > 118 {
			t.Errorf("help line %d is %d cells wide: %q", i+1, width, line)
		}
		if strings.HasPrefix(line, "╭") {
			panelWidth = width
		}
		if panelWidth > 0 && line != "" && strings.ContainsAny(line[:1], "│├╰") && width != panelWidth {
			t.Errorf("help line %d is %d cells wide, want %d: %q", i+1, width, panelWidth, line)
		}
	}
	if !strings.Contains(out.String(), "*") {
		t.Error("help panel lost the required marker")
	}
	if !strings.Contains(out.String(), "--help") {
		t.Error("help panel lost the help option")
	}
}

func TestPrintHelpHonoursNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("FORCE_COLOR", "")
	var out bytes.Buffer
	PrintHelp(&out, Help{Title: "SNARE", Usage: "snare [OPTIONS]"})
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatal("help emitted ANSI escapes with NO_COLOR set")
	}
}
