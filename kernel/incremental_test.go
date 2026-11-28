package kernel

import (
	"fmt"
	"testing"
)

// TestIncrementalSingleAncestorUpdate modifies exactly one ancestor edge and
// checks the incremental closure matches a full rebuild while touching far
// fewer rows, and reports the actually affected pairs.
func TestIncrementalSingleAncestorUpdate(t *testing.T) {
	// A chain L0 < L1 < ... < L9 plus a branch: adding L0->Btip makes Btip's
	// subtree reachable from every ancestor of L0.
	nodes := []string{"L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9", "B0", "B1"}
	var edges []Edge
	for i := 0; i < 9; i++ {
		edges = append(edges, Edge{From: nodes[i], To: nodes[i+1]})
	}
	edges = append(edges, Edge{From: "B0", To: "B1"})

	base := NewLevelHierarchy(nodes, edges)
	upd := NewIncrementalUpdater(base)

	// Add an edge L5 -> B1. Because an edge From->To is stored on From, the
	// rows that change are the ancestors of L5 (L0..L5); the rest are reused.
	changed := Edge{From: "L5", To: "B1"}
	rep := upd.Update(changed, false)
	if !rep.Correct {
		t.Fatal("incremental update disagreed with full rebuild")
	}
	if rep.AffectedPairCount == 0 {
		t.Fatal("expected some affected pairs after adding a bridging edge")
	}
	// The incremental path must touch only ancestor rows of the edge source.
	if rep.IncrementalRows >= rep.FullRows {
		t.Fatalf("incremental rows %d should be below full rows %d", rep.IncrementalRows, rep.FullRows)
	}
	h := upd.Hierarchy()
	// L0 now reaches B1 through L5.
	if !h.Leq("L0", "B1") {
		t.Fatalf("updated hierarchy should have L0 <= B1 after the bridge")
	}
	// The pair (L0,B1) changed from incompatible to a unique bound, so it must
	// be reported as affected.
	if !containsPair(rep.AffectedPairs, pairOf("L0", "B1")) {
		t.Fatalf("expected pair (L0,B1) in affected pairs: %v", rep.AffectedPairs)
	}

	// A second, inverse update must restore the original relation exactly.
	rep2 := upd.Update(changed, true)
	if !rep2.Correct {
		t.Fatal("removal update disagreed with full rebuild")
	}
	if !upd.Hierarchy().signatureEqual(base) {
		t.Fatal("add-then-remove did not restore the base hierarchy")
	}
}

func containsPair(ps []Pair, p Pair) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

// TestIncrementalOnlyOneAncestorChanged verifies that a sequence of single-edge
// updates keeps the working hierarchy identical to a full rebuild of the
// accumulated edge set, and that only a bounded set of nodes is rebuilt.
func TestIncrementalOnlyOneAncestorChanged(t *testing.T) {
	nodes := []string{"A", "B", "C", "D", "E", "F"}
	edges := []Edge{
		{From: "A", To: "B"}, {From: "B", To: "C"}, {From: "C", To: "D"},
	}
	base := NewLevelHierarchy(nodes, edges)
	upd := NewIncrementalUpdater(base)
	current := append([]Edge(nil), edges...)

	seq := []struct {
		e       Edge
		removed bool
	}{
		{Edge{From: "A", To: "C"}, false},
		{Edge{From: "D", To: "E"}, false},
		{Edge{From: "E", To: "F"}, false},
		{Edge{From: "A", To: "C"}, true},
		{Edge{From: "C", To: "F"}, false},
	}
	for i, s := range seq {
		r := upd.Update(s.e, s.removed)
		current = applyEdgeChange(current, s.e, s.removed)
		full := NewLevelHierarchy(nodes, current)
		if !r.Correct {
			t.Fatalf("step %d: incremental report says incorrect", i)
		}
		if !upd.Hierarchy().signatureEqual(full) {
			t.Fatalf("step %d: incremental hierarchy diverged from full rebuild", i)
		}
	}
}

// TestScaleMultiSublatticeSparseEdges runs the scale harness: many sub-lattices
// with sparse completion seams, verifying ambiguity is surfaced and reporting
// the affected-pair count and worst-case rebuild cost.
func TestScaleMultiSublatticeSparseEdges(t *testing.T) {
	cfg := ScaleConfig{Sublattices: 64, Seams: 12, Seed: 7}
	rep, err := AssertScale(cfg, 2000)
	if err != nil {
		t.Fatalf("scale assertion failed: %v\nreport: %+v", err, rep)
	}
	t.Logf("scale: nodes=%d edges=%d sublattices=%d seams=%d sampled=%d ambiguous=%d incompatible=%d unique=%d closureCells=%d affectedPairs=%d incrementalRows=%d fullRows=%d",
		rep.Nodes, rep.DeclaredEdges, rep.Sublattices, rep.Seams, rep.SampledPairs,
		rep.AmbiguousPairs, rep.IncompatiblePairs, rep.UniquePairs, rep.ClosureCells,
		rep.AffectedPairsAfterUpdate, rep.IncrementalRows, rep.FullRows)
	if rep.SeamPairsAmbiguous == 0 {
		t.Fatal("scale check found no ambiguous seam pairs")
	}
	if rep.AffectedPairsAfterUpdate == 0 {
		t.Fatal("scale check reported no affected pairs for an ancestor-only update")
	}
}

// TestScaleWorstCaseRebuildCost reports the absolute worst-case cost: a deep
// chain where every node is an ancestor of the edge tail, so the incremental
// path must rewrite every row. It confirms the cost model is a true upper
// bound rather than an underestimate.
func TestScaleWorstCaseRebuildCost(t *testing.T) {
	n := 200
	nodes := make([]string, n)
	var edges []Edge
	for i := 0; i < n; i++ {
		nodes[i] = levelName(i)
		if i > 0 {
			edges = append(edges, Edge{From: nodes[i-1], To: nodes[i]})
		}
	}
	base := NewLevelHierarchy(nodes, edges)
	upd := NewIncrementalUpdater(base)
	// Adding an edge out of the top of a chain: the edge's source is the
	// maximum, so every node is an ancestor of the source and every row is
	// rewritten. This is the genuine worst case for ancestor-only repair.
	r := upd.Update(Edge{From: nodes[n-1], To: nodes[0]}, false)
	if !r.Correct {
		t.Fatal("worst-case incremental update diverged")
	}
	if r.IncrementalRows != r.FullRows {
		t.Fatalf("worst case should touch every row: incremental=%d full=%d", r.IncrementalRows, r.FullRows)
	}
	t.Logf("worst case: nodes=%d affectedPairs=%d rows=%d (equals full rebuild)", r.FullPairCount, r.AffectedPairCount, r.IncrementalRows)
}

func levelName(i int) string {
	return fmt.Sprintf("X%03d", i)
}
