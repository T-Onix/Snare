package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/t-onix/snare/internal/scan"
	"github.com/t-onix/snare/internal/ui"
)

func main() {
	singleDomain := flag.String("d", "", "Single target domain or URL")
	filePath := flag.String("f", "", "File containing list of targets")
	manualTech := flag.String("t", "", "Manual technology & version lookup (e.g. nextjs:1.2.3 or apache:2.4.49)")
	specificCVEs := flag.String("sc", "", "Comma-separated list of specific CVEs to scan for (e.g. 'CVE-2021-41773,CVE-2014-0160')")
	severityFilter := flag.String("sv", "", "Only show CVEs at these severities: critical, high, medium, low (comma-separated)")
	outputPath := flag.String("o", "", "File to save results")
	jsonOutput := flag.Bool("json", false, "Output results as structured JSON lines")
	concurrency := flag.Int("c", 10, "Number of concurrent target workers")
	retries := flag.Int("rt", 2, "Number of retries for failed target requests")
	insecureTLS := flag.Bool("k", false, "Skip TLS certificate verification (use only when required)")

	voFlag := flag.Bool("vo", false, "Only display targets with version-matched CVEs")
	noBanner := flag.Bool("no-banner", false, "Disable startup ASCII banner")
	updateCmd := flag.Bool("update", false, "Update SNARE to the latest version via go install")

	help := ui.Help{
		Title:   "SNARE",
		Tagline: "Web Technology Fingerprinting & CVE Discovery Engine",
		Usage:   "snare [OPTIONS]",
		InputNote: "At least one input is required: -d URL, -f FILE, " +
			"or targets piped on stdin",
		Options: []ui.HelpOption{
			{Flag: "-d", Meta: "TEXT", Description: "Single target domain or URL"},
			{Flag: "-f", Meta: "PATH", Description: "Read targets from a file, one per line"},
			{Flag: "-t", Meta: "SPEC", Description: "Manual technology lookup, e.g. nextjs:1.2.3 or apache:2.4.49"},
			{Flag: "-sc", Meta: "CVEs", Description: "Scan only for a comma-separated CVE list"},
			{Flag: "-sv", Meta: "LEVELS", Description: "Show only critical, high, medium, or low CVEs"},
			{Flag: "-vo", Description: "Only show targets with version-matched CVEs"},
			{Flag: "-o", Meta: "PATH", Description: "Write plain-text results to a file"},
			{Flag: "-json", Description: "Emit structured JSON lines"},
			{Flag: "-c", Meta: "N", Description: "Concurrent target workers", Default: "10"},
			{Flag: "-rt", Meta: "N", Description: "Retries for failed target requests", Default: "2"},
			{Flag: "-k", Description: "Skip TLS certificate verification"},
			{Flag: "-no-banner", Description: "Disable the startup ASCII banner"},
			{Flag: "-update", Description: "Update SNARE to the latest version via go install"},
			{Flag: "-h, --help", Description: "Show this message and exit"},
		},
		Footer: []string{
			"* required  ·  snare -d example.com  ·  snare -f hosts -c 25",
			"Examples: snare -t apache:2.4.49  ·  subfinder -d example.com | snare -o results",
		},
	}

	flag.Usage = func() {
		ui.PrintHelp(os.Stderr, help)
	}
	// Explicit help belongs on stdout; flag.Usage keeps parse errors on stderr.
	for _, arg := range os.Args[1:] {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "-help" || arg == "--help" {
			ui.PrintHelp(os.Stdout, help)
			return
		}
	}
	flag.Parse()

	if *updateCmd {
		fmt.Println("[+] Updating SNARE to the latest version...")
		cmd := exec.Command("go", "install", "github.com/t-onix/snare@latest")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "[-] Update failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[+] SNARE updated successfully!")
		return
	}

	if *concurrency < 1 {
		fmt.Fprintln(os.Stderr, "[-] -c must be at least 1")
		os.Exit(2)
	}
	if *concurrency > 512 {
		fmt.Fprintln(os.Stderr, "[-] -c cannot exceed 512 workers")
		os.Exit(2)
	}
	if *retries < 0 {
		fmt.Fprintln(os.Stderr, "[-] -rt cannot be negative")
		os.Exit(2)
	}

	rawFilter := strings.TrimSpace(*specificCVEs)
	if rawFilter != "" {
		parsedSet, err := scan.ParseSpecificCVEFilter(rawFilter)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Invalid -sc value: %v\n", err)
			os.Exit(2)
		}
		scan.SpecificCVEs = parsedSet
	}

	rawSeverity := strings.TrimSpace(*severityFilter)
	if rawSeverity != "" {
		parsedSeverities, err := scan.ParseSeverityFilter(rawSeverity)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Invalid -sv value: %v\n", err)
			os.Exit(2)
		}
		scan.SeverityFilter = parsedSeverities
	}

	scan.RetryCount = *retries
	// Only -vo hides findings without CVEs. -sc and -sv just narrow which CVEs
	// are listed, while every detected technology is still reported.
	scan.VulnOnly = *voFlag
	ui.SetJSONMode(*jsonOutput)

	if !*noBanner && !*jsonOutput {
		ui.PrintBanner()
	}
	if *outputPath != "" {
		if err := ui.InitOutputFile(*outputPath); err != nil {
			fmt.Fprintf(os.Stderr, "[-] Failed to open output file: %v\n", err)
			os.Exit(1)
		}
		defer ui.CloseOutputFile()
	}

	if err := scan.InitScanner(*insecureTLS); err != nil {
		fmt.Fprintf(os.Stderr, "[-] Failed to initialize scanner engine: %v\n", err)
		os.Exit(1)
	}

	if *manualTech != "" {
		for _, item := range strings.Split(*manualTech, ",") {
			processManualTech(strings.TrimSpace(item))
		}
		return
	}

	queueSize := *concurrency * 4
	if queueSize < 100 {
		queueSize = 100
	}
	targetsChan := make(chan string, queueSize)
	tracker := &ui.ProgressTracker{}
	var bar *ui.ProgressBar
	if ui.ProgressEnabled(*jsonOutput, false) {
		bar = ui.NewProgressBar(tracker)
		ui.ScanBar = bar
		bar.Start()
		defer bar.StopBar()
	}

	var workers sync.WaitGroup
	for i := 0; i < *concurrency; i++ {
		workers.Add(1)
		go worker(targetsChan, &workers, tracker)
	}

	// A single producer streams input, so large target lists never sit in memory.
	go func() {
		defer close(targetsChan)
		if bar != nil {
			defer tracker.ProducerFinished()
		}
		// Dedupe across -d, -f, and stdin. One producer owns the map, so it needs
		// no lock and duplicates never take a worker slot.
		seenTargets := make(map[string]struct{})
		if target := strings.TrimSpace(*singleDomain); target != "" {
			queueUniqueTarget(target, targetsChan, seenTargets, tracker)
		}
		if *filePath != "" {
			file, err := os.Open(*filePath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[-] Cannot open target file %q: %v\n", *filePath, err)
			} else {
				if err := streamTargets(file, targetsChan, seenTargets, tracker); err != nil {
					fmt.Fprintf(os.Stderr, "[-] Error reading target file %q: %v\n", *filePath, err)
				}
				if err := file.Close(); err != nil {
					fmt.Fprintf(os.Stderr, "[-] Error closing target file %q: %v\n", *filePath, err)
				}
			}
		}

		stat, err := os.Stdin.Stat()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Cannot inspect stdin: %v\n", err)
			return
		}
		if stat.Mode()&os.ModeCharDevice == 0 {
			if err := streamTargets(os.Stdin, targetsChan, seenTargets, tracker); err != nil && !errors.Is(err, os.ErrClosed) {
				fmt.Fprintf(os.Stderr, "[-] Error reading stdin: %v\n", err)
			}
		}
	}()

	workers.Wait()
}

func streamTargets(input *os.File, out chan<- string, seen map[string]struct{}, trackers ...*ui.ProgressTracker) error {
	scanner := bufio.NewScanner(input)
	// Some generated target lists exceed the scanner's 64 KiB default line limit.
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		queueUniqueTarget(scanner.Text(), out, seen, trackers...)
	}
	return scanner.Err()
}

func queueUniqueTarget(raw string, out chan<- string, seen map[string]struct{}, trackers ...*ui.ProgressTracker) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return
	}
	key := strings.TrimSuffix(strings.ToLower(target), "/")
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	for _, tracker := range trackers {
		if tracker != nil {
			tracker.AddTarget()
		}
	}
	out <- target
}

func worker(targets <-chan string, wg *sync.WaitGroup, tracker *ui.ProgressTracker) {
	defer wg.Done()
	for target := range targets {
		report := scan.ProcessTarget(target)
		if len(report.Results) > 0 {
			ui.RenderTargetCard(report.URL, report.Results)
		} else if report.Status != "" {
			ui.RenderStatusCard(report.URL, report.Status, report.Detail)
		}
		if tracker != nil {
			tracker.Complete()
		}
	}
}

func processManualTech(rawInput string) {
	res, ok := scan.ProcessManualTech(rawInput)
	if !ok {
		return
	}
	if scan.VulnOnly && len(res.CVEs) == 0 {
		return
	}
	ui.RenderTargetCard(fmt.Sprintf("MANUAL LOOKUP [%s]", rawInput), []scan.TechResult{res})
}
