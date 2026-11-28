package kernel

import (
	"encoding/json"
	"testing"
)

// baseInput returns the shared hierarchy used by the incident scenarios.
//
//	Levels:  PUBLIC < INTERNAL < SECRET   (a genuine chain lattice)
//	Domain "hr":   payroll -> manager   (manager implies payroll privilege)
//	Domain "fin":  ledger, manager      (independent domain)
func baseInput() Input {
	return Input{
		AsOf: "2026-06-01T00:00:00Z",
		Levels: LevelHierarchyInput{
			Nodes: []string{"PUBLIC", "INTERNAL", "SECRET"},
			Edges: []Edge{
				{From: "PUBLIC", To: "INTERNAL"},
				{From: "INTERNAL", To: "SECRET"},
			},
		},
		CategoryDomains: []CategoryDomainInput{
			{Domain: "hr", Nodes: []string{"payroll", "manager"}, Edges: []Edge{{From: "payroll", To: "manager"}}},
			{Domain: "fin", Nodes: []string{"ledger", "manager"}, Edges: []Edge{}},
		},
	}
}

func cat(domain, name string) Category { return Category{Domain: domain, Name: name} }

// incidentInput models the reported mistake: an overwriting pipeline keeps only
// the newest fragment version, dropping the fin:ledger category, and then sends
// a paragraph that mixes hr:payroll with fin:ledger to a receiver cleared only
// for hr:payroll.
func incidentInput() Input {
	in := baseInput()
	in.Fragments = []FragmentInput{
		{ID: "F1", ContentDigest: "d1"},
		{ID: "F2", ContentDigest: "d2"},
	}
	in.Batches = []BatchInput{
		{ID: "b1", Imports: []ImportInput{
			{Fragment: "F1", Label: Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}}, Digest: "d1a"},
			{Fragment: "F2", Label: Label{Level: "INTERNAL", Categories: []Category{cat("fin", "ledger")}}, Digest: "d2a"},
		}},
		{ID: "b2", Imports: []ImportInput{
			// A "correction" that lowers F1's level without changing category.
			{Fragment: "F1", Label: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}, Digest: "d1b"},
			// A newer sanitized version of F2 with no categories at all.
			{Fragment: "F2", Label: Label{Level: "PUBLIC"}, Digest: "d2b"},
		}},
	}
	in.Components = []ComponentInput{
		{ID: "K1", Fragments: []string{"F1"}},
		{ID: "K2", Fragments: []string{"F2"}},
	}
	in.Approvals = []ApprovalInput{
		{
			ID:             "A1",
			Component:      "K1",
			Digest:         "d1a",
			ReceiverDomain: "hr",
			From:           Label{Level: "SECRET", Categories: []Category{cat("hr", "payroll")}},
			To:             Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}},
			ExpiresAt:      "2026-12-31T00:00:00Z",
		},
	}
	in.Receivers = []ReceiverInput{
		{ID: "R1", Domain: "hr", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "payroll")}}},
	}
	in.Paragraphs = []ParagraphInput{
		{
			ID:       "P1",
			Receiver: "R1",
			Segments: []SegmentInput{
				{Component: "K1", Approval: "A1"},
				{Component: "K2"},
			},
		},
	}
	return in
}

func mustReview(t *testing.T, in Input) *Report {
	t.Helper()
	e, err := NewEngine(in)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	rep, err := e.Review()
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	return rep
}

// TestIncidentOverwriteMasksViolation is the primary regression test: the
// correct fold rejects the paragraph, while the latest-wins pipeline accepts
// it, so the report must flag a masked violation.
func TestIncidentOverwriteMasksViolation(t *testing.T) {
	rep := mustReview(t, incidentInput())

	// Fragment F2's fold must keep fin:ledger even though the latest version
	// dropped it.
	var f2 *FragmentReport
	for i := range rep.Fragments {
		if rep.Fragments[i].ID == "F2" {
			f2 = &rep.Fragments[i]
		}
	}
	if f2 == nil {
		t.Fatal("missing fragment F2 report")
	}
	if f2.Status != "ok" {
		t.Fatalf("F2 fold status = %q: %s", f2.Status, f2.Detail)
	}
	if f2.Merged.Level != "INTERNAL" {
		t.Fatalf("F2 folded level = %q, want INTERNAL", f2.Merged.Level)
	}
	if !containsCategory(f2.Merged.Categories, cat("fin", "ledger")) {
		t.Fatalf("F2 fold dropped fin:ledger: %v", f2.Merged.Categories)
	}
	if !f2.OverwriteDetected {
		t.Fatalf("expected overwrite detection for F2: %s", f2.OverwriteDetail)
	}

	var p1 *DeliveryReport
	for i := range rep.Deliveries {
		if rep.Deliveries[i].Paragraph == "P1" {
			p1 = &rep.Deliveries[i]
		}
	}
	if p1 == nil {
		t.Fatal("missing delivery P1")
	}
	if p1.Status != KindUnauthorized {
		t.Fatalf("P1 status = %q, want unauthorized; reason: %s", p1.Status, p1.Reason)
	}
	if p1.NaiveStatus != KindOK {
		t.Fatalf("P1 naive (latest-wins) status = %q, want ok", p1.NaiveStatus)
	}
	if !p1.OverwriteMaskedViolation {
		t.Fatal("expected overwriteMaskedViolation=true")
	}
	// The K2 segment is the one that fails, because fin:ledger is not cleared.
	var k2 *SegmentReport
	for i := range p1.Segments {
		if p1.Segments[i].Component == "K2" {
			k2 = &p1.Segments[i]
		}
	}
	if k2 == nil || k2.DeliveryStatus != KindUnauthorized {
		t.Fatalf("K2 segment = %+v, want unauthorized", k2)
	}
	if len(k2.MissingCategories) == 0 || !k2.MissingCategories[0].Equal(cat("fin", "ledger")) {
		t.Fatalf("expected missing category fin:ledger, got %v", k2.MissingCategories)
	}
	// The K1 segment passed through approval A1.
	var k1 *SegmentReport
	for i := range p1.Segments {
		if p1.Segments[i].Component == "K1" {
			k1 = &p1.Segments[i]
		}
	}
	if k1 == nil || k1.DowngradeStatus != ApprOK || k1.DeliveryStatus != KindOK {
		t.Fatalf("K1 segment = %+v, want approved and delivered", k1)
	}
	if k1.Effective.Level != "INTERNAL" {
		t.Fatalf("K1 effective level = %q, want INTERNAL after approval", k1.Effective.Level)
	}
}

// TestReplayAcceptsIncidentReport proves the independent verifier re-derives
// the same verdict from relation tables and witnesses alone.
func TestReplayAcceptsIncidentReport(t *testing.T) {
	rep := mustReview(t, incidentInput())
	if res := Replay(rep); !res.OK {
		t.Fatalf("replay rejected the honest report:\n%s", ReplayProblemsString(res))
	}
}

// TestReplayRejectsTamperedReport proves replay is a real check: flipping a
// decision must be caught.
func TestReplayRejectsTamperedReport(t *testing.T) {
	rep := mustReview(t, incidentInput())
	// Change an unauthorized paragraph to ok and re-sign so only the decision
	// itself, not the signature, is wrong.
	for i := range rep.Deliveries {
		if rep.Deliveries[i].Paragraph == "P1" {
			rep.Deliveries[i].Status = KindOK
		}
	}
	signReport(rep)
	res := Replay(rep)
	if res.OK {
		t.Fatal("replay accepted a tampered report")
	}
	// Corrupting the relation table must also be caught.
	rep2 := mustReview(t, incidentInput())
	rep2.Levels.Rows[0] = rep2.Levels.Rows[1] // break reflexivity/antisymmetry
	signReport(rep2)
	if res := Replay(rep2); res.OK {
		t.Fatal("replay accepted a corrupted relation table")
	}
}

// TestReplayJSONRoundTrip ensures a report survives serialisation and still
// replays, which is how an independent verifier would receive it.
func TestReplayJSONRoundTrip(t *testing.T) {
	rep := mustReview(t, incidentInput())
	blob, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	if res := Replay(&decoded); !res.OK {
		t.Fatalf("replay of round-tripped report failed:\n%s", ReplayProblemsString(res))
	}
}

// TestCrossDomainSameWord is the "same word, different classification domain"
// requirement: a "manager" category in the fin domain must not satisfy an hr
// clearance, even though the word is identical.
func TestCrossDomainSameWord(t *testing.T) {
	in := baseInput()
	in.Fragments = []FragmentInput{{ID: "Fhr", ContentDigest: "x"}, {ID: "Ffin", ContentDigest: "y"}}
	in.Batches = []BatchInput{{ID: "b1", Imports: []ImportInput{
		{Fragment: "Fhr", Label: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "manager")}}, Digest: "x1"},
		{Fragment: "Ffin", Label: Label{Level: "INTERNAL", Categories: []Category{cat("fin", "manager")}}, Digest: "y1"},
	}}}
	in.Components = []ComponentInput{
		{ID: "Khr", Fragments: []string{"Fhr"}},
		{ID: "Kfin", Fragments: []string{"Ffin"}},
	}
	in.Receivers = []ReceiverInput{
		{ID: "Rmanager", Domain: "hr", Clearance: Label{Level: "INTERNAL", Categories: []Category{cat("hr", "manager")}}},
	}
	in.Paragraphs = []ParagraphInput{
		{ID: "PHR", Receiver: "Rmanager", Segments: []SegmentInput{{Component: "Khr"}}},
		{ID: "PFIN", Receiver: "Rmanager", Segments: []SegmentInput{{Component: "Kfin"}}},
	}

	rep := mustReview(t, in)
	status := map[string]string{}
	for _, d := range rep.Deliveries {
		status[d.Paragraph] = d.Status
	}
	if status["PHR"] != KindOK {
		t.Fatalf("hr:manager delivery = %q, want ok", status["PHR"])
	}
	if status["PFIN"] != KindUnauthorized {
		t.Fatalf("fin:manager delivery = %q, want unauthorized (cross-domain)", status["PFIN"])
	}
	if res := Replay(rep); !res.OK {
		t.Fatalf("replay failed:\n%s", ReplayProblemsString(res))
	}
}
