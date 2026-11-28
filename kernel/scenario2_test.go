package kernel

import (
	"testing"
)

// TestCrossBatchRepeatedComposition imports the same fragments across many
// batches, repeatedly lowering and raising their levels, and checks the fold
// is order-insensitive in value (the join of every version) and that a
// scattered multi-version history beats latest-wins.
func TestCrossBatchRepeatedComposition(t *testing.T) {
	in := baseInput()
	in.Fragments = []FragmentInput{{ID: "F", ContentDigest: "d"}}
	in.Batches = []BatchInput{
		{ID: "b1", Imports: []ImportInput{{Fragment: "F", Label: Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}}, Digest: "v1"}}},
		{ID: "b2", Imports: []ImportInput{{Fragment: "F", Label: Label{Level: "INTERNAL", Categories: []Category{cat("fin", "ledger")}}, Digest: "v2"}}},
		{ID: "b3", Imports: []ImportInput{{Fragment: "F", Label: Label{Level: "INTERNAL"}, Digest: "v3"}}},
		{ID: "b4", Imports: []ImportInput{{Fragment: "F", Label: Label{Level: "PUBLIC"}, Digest: "v4"}}},
	}
	in.Components = []ComponentInput{{ID: "K", Fragments: []string{"F"}}}

	rep := mustReview(t, in)
	fr := rep.Fragments[0]
	if fr.Status != "ok" {
		t.Fatalf("fold status %q: %s", fr.Status, fr.Detail)
	}
	// The join of all versions is SECRET with both categories.
	if fr.Merged.Level != "SECRET" {
		t.Fatalf("folded level = %q, want SECRET", fr.Merged.Level)
	}
	if !containsCategory(fr.Merged.Categories, cat("hr", "payroll")) ||
		!containsCategory(fr.Merged.Categories, cat("fin", "ledger")) {
		t.Fatalf("fold lost categories: %v", fr.Merged.Categories)
	}
	if fr.LatestOnly.Level != "PUBLIC" || len(fr.LatestOnly.Categories) != 0 {
		t.Fatalf("latest-only = %s, want PUBLIC with no categories", LabelKey(fr.LatestOnly))
	}
	if !fr.OverwriteDetected {
		t.Fatal("expected overwrite detection across four batches")
	}

	// Reordering the batches must not change the folded value, because the
	// join is commutative and associative.
	in.Batches[0], in.Batches[3] = in.Batches[3], in.Batches[0]
	rep2 := mustReview(t, in)
	if LabelKey(rep2.Fragments[0].Merged) != LabelKey(fr.Merged) {
		t.Fatalf("fold changed under batch reordering: %s vs %s",
			LabelKey(rep2.Fragments[0].Merged), LabelKey(fr.Merged))
	}
}

// TestExpiredApprovalDenied checks that an approval whose expiry precedes the
// evaluation instant is rejected even though its binding is otherwise correct.
func TestExpiredApprovalDenied(t *testing.T) {
	in := baseInput()
	in.AsOf = "2027-01-15T00:00:00Z"
	in.Fragments = []FragmentInput{{ID: "F", ContentDigest: "d"}}
	in.Batches = []BatchInput{{ID: "b1", Imports: []ImportInput{
		{Fragment: "F", Label: Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}}, Digest: "d1"},
	}}}
	in.Components = []ComponentInput{{ID: "K", Fragments: []string{"F"}}}
	in.Approvals = []ApprovalInput{{
		ID:             "Aexp",
		Component:      "K",
		Digest:         "d1",
		ReceiverDomain: "hr",
		From:           Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}},
		To:             Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}},
		ExpiresAt:      "2026-12-31T00:00:00Z", // before asOf
	}}
	in.Receivers = []ReceiverInput{{ID: "R", Domain: "hr", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}}}
	in.Paragraphs = []ParagraphInput{{ID: "P", Receiver: "R", Segments: []SegmentInput{{Component: "K", Approval: "Aexp"}}}}

	rep := mustReview(t, in)
	if rep.Approvals[0].Status != ApprExpired {
		t.Fatalf("approval status = %q, want expired", rep.Approvals[0].Status)
	}
	if rep.Deliveries[0].Status != KindUnauthorized {
		t.Fatalf("delivery status = %q, want unauthorized", rep.Deliveries[0].Status)
	}
	if rep.Deliveries[0].Segments[0].DowngradeStatus != ApprExpired {
		t.Fatalf("segment downgrade status = %q, want expired", rep.Deliveries[0].Segments[0].DowngradeStatus)
	}
	// Without the approval the SECRET content would fail anyway; the naive
	// pipeline must agree here (latest version is also SECRET).
	if res := Replay(rep); !res.OK {
		t.Fatalf("replay failed:\n%s", ReplayProblemsString(res))
	}
}

// TestApprovalOnlyAffectsItsBinding checks the "approvals only affect the
// component, digest and receiver domain they are bound to" rule.
func TestApprovalOnlyAffectsItsBinding(t *testing.T) {
	// Two components: K1 carries the approval, K2 is an identical-labelled
	// sibling that must NOT be downgraded by K1's approval. A receiver in
	// another domain must also not benefit.
	in := baseInput()
	in.Fragments = []FragmentInput{{ID: "F1", ContentDigest: "d1"}, {ID: "F2", ContentDigest: "d2"}}
	in.Batches = []BatchInput{{ID: "b1", Imports: []ImportInput{
		{Fragment: "F1", Label: Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}}, Digest: "dig1"},
		{Fragment: "F2", Label: Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}}, Digest: "dig2"},
	}}}
	in.Components = []ComponentInput{
		{ID: "K1", Fragments: []string{"F1"}},
		{ID: "K2", Fragments: []string{"F2"}},
	}
	in.Approvals = []ApprovalInput{{
		ID:             "A1",
		Component:      "K1",
		Digest:         "dig1",
		ReceiverDomain: "hr",
		From:           Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}},
		To:             Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}},
		ExpiresAt:      "2026-12-31T00:00:00Z",
	}}
	in.Receivers = []ReceiverInput{
		{ID: "Rhr", Domain: "hr", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}},
		{ID: "Rfin", Domain: "fin", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}},
	}
	in.Paragraphs = []ParagraphInput{
		// K1 in its own domain: approval applies, delivered.
		{ID: "own", Receiver: "Rhr", Segments: []SegmentInput{{Component: "K1", Approval: "A1"}}},
		// K2 reusing K1's approval: component mismatch, unauthorized.
		{ID: "sibling", Receiver: "Rhr", Segments: []SegmentInput{{Component: "K2", Approval: "A1"}}},
		// K1 in a different domain: domain mismatch, unauthorized.
		{ID: "otherdom", Receiver: "Rfin", Segments: []SegmentInput{{Component: "K1", Approval: "A1"}}},
		// Segment naming a digest that doesn't match the approval: unauthorized.
		{ID: "wrongdig", Receiver: "Rhr", Segments: []SegmentInput{{Component: "K1", Approval: "A1", Digest: "dig2"}}},
	}
	rep := mustReview(t, in)
	got := map[string]string{}
	for _, d := range rep.Deliveries {
		got[d.Paragraph] = d.Status
	}
	want := map[string]string{
		"own":      KindOK,
		"sibling":  KindUnauthorized,
		"otherdom": KindUnauthorized,
		"wrongdig": KindUnauthorized,
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("paragraph %s = %q, want %q", k, got[k], v)
		}
	}
	if res := Replay(rep); !res.OK {
		t.Fatalf("replay failed:\n%s", ReplayProblemsString(res))
	}
}

// TestCycleEntailmentExplained checks that a cycle in the level order is
// reported as a distinct "cycle" explanation, never silently resolved.
func TestCycleEntailmentExplained(t *testing.T) {
	in := baseInput()
	in.Levels.Edges = append(in.Levels.Edges, Edge{From: "SECRET", To: "INTERNAL"}) // cycle
	in.Fragments = []FragmentInput{{ID: "F", ContentDigest: "d"}}
	in.Batches = []BatchInput{{ID: "b1", Imports: []ImportInput{
		{Fragment: "F", Label: Label{Level: "INTERNAL"}, Digest: "d1"},
	}}}
	in.Components = []ComponentInput{{ID: "K", Fragments: []string{"F"}}}
	in.Receivers = []ReceiverInput{{ID: "R", Domain: "hr", Clearance: Label{Level: "SECRET"}}}
	in.Paragraphs = []ParagraphInput{{ID: "P", Receiver: "R", Segments: []SegmentInput{{Component: "K"}}}}

	rep := mustReview(t, in)
	if len(rep.Levels.Cycles) == 0 {
		t.Fatal("expected a witness cycle in the report")
	}
	for _, cyc := range rep.Levels.Cycles {
		if err := validateCyclePath(cyc, edgeSet(in.Levels.Edges)); err != nil {
			t.Fatalf("bad cycle witness: %v", err)
		}
	}
	if rep.Deliveries[0].Status != KindCycle {
		t.Fatalf("delivery = %q, want cycle", rep.Deliveries[0].Status)
	}
	if rep.Summary.Cycles != 1 {
		t.Fatalf("summary cycles = %d, want 1", rep.Summary.Cycles)
	}
	if res := Replay(rep); !res.OK {
		t.Fatalf("replay failed:\n%s", ReplayProblemsString(res))
	}
}

// TestCategoryCycleExplained checks that a cycle in category entailment is a
// separate, distinct explanation from a level cycle.
func TestCategoryCycleExplained(t *testing.T) {
	in := baseInput()
	in.CategoryDomains[0].Edges = append(in.CategoryDomains[0].Edges, Edge{From: "manager", To: "payroll"})
	in.Fragments = []FragmentInput{{ID: "F", ContentDigest: "d"}}
	in.Batches = []BatchInput{{ID: "b1", Imports: []ImportInput{
		{Fragment: "F", Label: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}, Digest: "d1"},
	}}}
	in.Components = []ComponentInput{{ID: "K", Fragments: []string{"F"}}}
	in.Receivers = []ReceiverInput{{ID: "R", Domain: "hr", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}}}
	in.Paragraphs = []ParagraphInput{{ID: "P", Receiver: "R", Segments: []SegmentInput{{Component: "K"}}}}

	rep := mustReview(t, in)
	cyc := in.CategoryDomains[0].Edges
	found := false
	for _, cr := range rep.Categories {
		if cr.Domain == "hr" && len(cr.Cycles) > 0 {
			found = true
			if err := validateCyclePath(cr.Cycles[0], edgeSet(cyc)); err != nil {
				t.Fatalf("bad category cycle witness: %v", err)
			}
		}
	}
	if !found {
		t.Fatal("expected a category cycle witness")
	}
	if rep.Deliveries[0].Status != KindCycle {
		t.Fatalf("delivery = %q, want cycle", rep.Deliveries[0].Status)
	}
}

// TestUnauthorizedVsInconsistent checks that an undeclared category (no
// consistent evidence that it is what it claims) is explained separately from a
// plain authorization failure.
func TestUnauthorizedVsInconsistent(t *testing.T) {
	in := baseInput()
	in.Fragments = []FragmentInput{{ID: "F1", ContentDigest: "d1"}, {ID: "F2", ContentDigest: "d2"}}
	in.Batches = []BatchInput{{ID: "b1", Imports: []ImportInput{
		// Declared, known category, but the receiver lacks it -> unauthorized.
		{Fragment: "F1", Label: Label{Level: "INTERNAL", Categories: []Category{cat("fin", "ledger")}}, Digest: "d1"},
		// Undeclared category "secretx" -> inconsistent, not merely unauthorized.
		{Fragment: "F2", Label: Label{Level: "INTERNAL", Categories: []Category{cat("fin", "secretx")}}, Digest: "d2"},
	}}}
	in.Components = []ComponentInput{{ID: "K1", Fragments: []string{"F1"}}, {ID: "K2", Fragments: []string{"F2"}}}
	in.Receivers = []ReceiverInput{{ID: "R", Domain: "fin", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("fin", "manager")}}}}
	in.Paragraphs = []ParagraphInput{
		{ID: "PU", Receiver: "R", Segments: []SegmentInput{{Component: "K1"}}},
		{ID: "PI", Receiver: "R", Segments: []SegmentInput{{Component: "K2"}}},
	}
	rep := mustReview(t, in)
	got := map[string]string{}
	var piSeg *SegmentReport
	for _, d := range rep.Deliveries {
		got[d.Paragraph] = d.Status
		if d.Paragraph == "PI" && len(d.Segments) > 0 {
			piSeg = &d.Segments[0]
		}
	}
	if got["PU"] != KindUnauthorized {
		t.Fatalf("known-but-uncleared = %q, want unauthorized", got["PU"])
	}
	// An undeclared category yields no consistent evidence: the segment is
	// reported "unknown" and the paragraph is classified "inconsistent".
	if piSeg == nil || piSeg.DeliveryStatus != "unknown" {
		t.Fatalf("undeclared-category segment = %+v, want unknown", piSeg)
	}
	if got["PI"] != KindInconsistent {
		t.Fatalf("undeclared category paragraph = %q, want inconsistent", got["PI"])
	}
	// The fragment with an undeclared category cannot be merged at all.
	for _, fr := range rep.Fragments {
		if fr.ID == "F2" && fr.Status != "unknown" {
			t.Fatalf("F2 fold status = %q, want unknown", fr.Status)
		}
	}
	// The three explanations must remain distinct: unauthorized vs unknown vs
	// inconsistent are different strings.
	if KindUnauthorized == KindInconsistent || piSeg.DeliveryStatus == KindUnauthorized {
		t.Fatal("unauthorized and inconsistent must be distinct explanations")
	}
}
