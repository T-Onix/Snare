package ui

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/t-onix/snare/internal/scan"
)

func TestWrapANSIContainsLongWordsAndDescriptions(t *testing.T) {
	const width = 34
	input := ColorPeach + "[PARTIAL LOOKUP]" + ColorReset + " " +
		strings.Repeat("https://provider.example/api/very-long-unbroken-path/", 4) + " " +
		strings.Repeat("long vulnerability description ", 8) + "🔥"
	lines := wrapANSI(input, width)
	if len(lines) < 3 {
		t.Fatalf("expected wrapping of long contents, got %d lines", len(lines))
	}
	for i, line := range lines {
		if got := visibleLength(line); got > width {
			t.Errorf("wrapped line %d has visible width %d > %d: %q", i, got, width, line)
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "[PARTIAL LOOKUP]") {
		t.Fatal("wrapping dropped visible warning text")
	}
}

func TestRenderTargetCardKeepsLongRowsInsideBorders(t *testing.T) {
	previousStdout := os.Stdout
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousJSONMode := isJSONMode
	SetJSONMode(false)
	os.Stdout = writePipe

	RenderTargetCard("https://example.test/"+strings.Repeat("very-long-path-segment/", 12), []scan.TechResult{{
		Tech:      scan.TechMatch{Name: "Apache HTTP Server", Version: "2.4.6"},
		CVEStatus: "matched_partial",
		CVEError:  strings.Repeat("provider.example/path/", 30),
		CVEs: []scan.CVEInfo{{
			ID: "CVE-2025-12345", Severity: "HIGH", CVSS: 7.5,
			Summary: strings.Repeat("unbroken-summary-token", 12) + " affects a long description",
		}},
	}})
	_ = writePipe.Close()
	os.Stdout = previousStdout
	SetJSONMode(previousJSONMode)
	defer readPipe.Close()

	output, err := io.ReadAll(readPipe)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(output), "\n") {
		if got := visibleLength(line); got > 115 {
			t.Errorf("rendered output line %d exceeds box width: %d cells", i+1, got)
		}
	}
}
