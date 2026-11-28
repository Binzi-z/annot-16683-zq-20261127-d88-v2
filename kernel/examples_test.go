package kernel

import (
	"encoding/json"
	"os"
	"testing"
)

// TestExampleFilesReviewAndReplay loads the shipped example inputs (used by the
// CLI) and checks they produce the documented verdicts and replay cleanly.
func TestExampleFilesReviewAndReplay(t *testing.T) {
	cases := []struct {
		file       string
		wantStatus string
		check      func(t *testing.T, rep *Report)
	}{
		{
			file:       "../examples/incident.json",
			wantStatus: KindUnauthorized,
			check: func(t *testing.T, rep *Report) {
				if !rep.Deliveries[0].OverwriteMaskedViolation {
					t.Error("incident should be masked by latest-wins overwrite")
				}
			},
		},
		{
			file:       "../examples/ambiguous.json",
			wantStatus: KindAmbiguous,
			check: func(t *testing.T, rep *Report) {
				var comp *ComponentReport
				for i := range rep.Components {
					if rep.Components[i].ID == "KAB" {
						comp = &rep.Components[i]
					}
				}
				if comp == nil || comp.Merge == nil {
					t.Fatal("missing KAB component merge")
				}
				if len(comp.Merge.Minimal) != 2 {
					t.Errorf("expected 2 minimal bounds, got %v", comp.Merge.Minimal)
				}
				if len(comp.Merge.Excluded) != 1 || comp.Merge.Excluded[0].Excluded != "Z" {
					t.Errorf("expected Z excluded, got %+v", comp.Merge.Excluded)
				}
			},
		},
	}
	for _, tc := range cases {
		data, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		var in Input
		if err := json.Unmarshal(data, &in); err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		rep := mustReview(t, in)
		if rep.Deliveries[0].Status != tc.wantStatus {
			t.Fatalf("%s: delivery status %q, want %q", tc.file, rep.Deliveries[0].Status, tc.wantStatus)
		}
		if res := Replay(rep); !res.OK {
			t.Fatalf("%s: replay failed:\n%s", tc.file, ReplayProblemsString(res))
		}
		tc.check(t, rep)
	}
}
