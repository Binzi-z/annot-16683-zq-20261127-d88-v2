// Command verifykernel is the offline review CLI. It reads an archive packet
// description (JSON) from a file or stdin, runs the review, writes the
// replayable report, and by default replays the report with the independent
// verifier before exiting.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"example.invalid/local-fixture/kernel"
)

func main() {
	var (
		inPath   = flag.String("in", "-", "input JSON path, or - for stdin")
		outPath  = flag.String("out", "-", "report JSON path, or - for stdout")
		noReplay = flag.Bool("no-replay", false, "skip the independent replay check")
		quiet    = flag.Bool("quiet", false, "suppress the human summary on stderr")
	)
	flag.Parse()

	in, err := readInput(*inPath)
	if err != nil {
		fatal("read input: %v", err)
	}

	engine, err := kernel.NewEngine(in)
	if err != nil {
		fatal("invalid input: %v", err)
	}
	report, err := engine.Review()
	if err != nil {
		fatal("review: %v", err)
	}

	if !*noReplay {
		// Replay independently from the serialised report, exactly as a third
		// party would after receiving it.
		blob, err := json.Marshal(report)
		if err != nil {
			fatal("marshal report: %v", err)
		}
		var received kernel.Report
		if err := json.Unmarshal(blob, &received); err != nil {
			fatal("unmarshal report: %v", err)
		}
		res := kernel.Replay(&received)
		report.Verify = &res
		if !res.OK {
			if err := writeReport(*outPath, report); err != nil {
				fatal("write report: %v", err)
			}
			fatal("replay rejected the report:\n%s", kernel.ReplayProblemsString(res))
		}
	}

	if err := writeReport(*outPath, report); err != nil {
		fatal("write report: %v", err)
	}
	if !*quiet {
		printSummary(report)
	}
	if report.Summary.Failing > 0 {
		// Failing deliveries are a policy finding, not a tool error. Use a
		// distinct exit code so scripts can tell them apart from malformed
		// input (exit 1).
		os.Exit(2)
	}
}

func readInput(path string) (kernel.Input, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return kernel.Input{}, err
	}
	var in kernel.Input
	if err := json.Unmarshal(data, &in); err != nil {
		return kernel.Input{}, err
	}
	return in, nil
}

func writeReport(path string, report *kernel.Report) error {
	blob, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	blob = append(blob, '\n')
	if path == "-" {
		_, err := os.Stdout.Write(blob)
		return err
	}
	return os.WriteFile(path, blob, 0o644)
}

func printSummary(r *kernel.Report) {
	s := r.Summary
	fmt.Fprintf(os.Stderr, "deliveries: %d total, %d ok, %d failing (cycle=%d unauthorized=%d inconsistent=%d ambiguous=%d incompatible=%d)\n",
		s.Total, s.OK, s.Failing, s.Cycles, s.Unauthorized, s.Inconsistent, s.Ambiguous, s.Incompatible)
	for _, d := range r.Deliveries {
		if d.Status == kernel.KindOK {
			continue
		}
		masked := ""
		if d.OverwriteMaskedViolation {
			masked = " [masked by latest-wins overwrite]"
		}
		fmt.Fprintf(os.Stderr, "  paragraph %s -> %s: %s%s\n", d.Paragraph, d.Status, d.Reason, masked)
	}
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "verifykernel: "+format+"\n", args...)
	os.Exit(1)
}
