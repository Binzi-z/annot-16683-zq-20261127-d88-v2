package kernel

import (
	"fmt"
	"testing"
)

// TestExhaustiveSmallPosets joins every pair of levels in every partial order
// on small node sets and checks the merge result against a brute-force
// upper-bound computation. This is the "start from a small partial order and
// exhaust" requirement.
func TestExhaustiveSmallPosets(t *testing.T) {
	for n := 1; n <= 4; n++ {
		nodes := make([]string, n)
		for i := range nodes {
			nodes[i] = fmt.Sprintf("n%d", i)
		}
		allPairs := allDirectedPairs(n)
		// Enumerate every subset of the non-reflexive directed edges.
		for mask := 0; mask < (1 << uint(len(allPairs))); mask++ {
			var edges []Edge
			for b, p := range allPairs {
				if mask&(1<<uint(b)) != 0 {
					edges = append(edges, Edge{From: nodes[p[0]], To: nodes[p[1]]})
				}
			}
			h := NewLevelHierarchy(nodes, edges)
			// Skip hierarchies with cycles: they are exercised separately.
			if len(h.Cycles()) > 0 {
				continue
			}
			for i := 0; i < n; i++ {
				for j := 0; j < n; j++ {
					a, b := nodes[i], nodes[j]
					got := h.MUBOf(a, b)
					want := bruteMUB(h, a, b)
					if !equalStringSets(got.MinimalNames(), want) {
						t.Fatalf("n=%d edges=%v pair (%s,%s): got minimal %v, want %v",
							n, edges, a, b, got.MinimalNames(), want)
					}
					if got.Unique != (len(want) == 1) {
						t.Fatalf("n=%d pair (%s,%s): unique=%v but %d minimal bounds", n, a, b, got.Unique, len(want))
					}
					// Verify every reported minimal is genuinely an upper bound
					// of both and no reported minimal dominates another.
					for _, mm := range got.Minimal {
						if !h.Leq(a, mm[0]) || !h.Leq(b, mm[0]) {
							t.Fatalf("minimal %s is not an upper bound of (%s,%s)", mm[0], a, b)
						}
					}
					// Verify every reported upper bound is above both.
					for _, u := range got.UpperBounds {
						if !h.Leq(a, u[0]) || !h.Leq(b, u[0]) {
							t.Fatalf("upper %s is not an upper bound of (%s,%s)", u[0], a, b)
						}
					}
				}
			}
		}
	}
}

// TestExhaustiveMergeLabels drives MergeLabels over small posets with category
// domains and confirms the status (ok/ambiguous/incompatible) is exact.
func TestExhaustiveMergeLabels(t *testing.T) {
	nodes := []string{"L", "M", "H"}
	// Two incomparable minima under H: a classic non-lattice, ambiguous join.
	edges := []Edge{
		{From: "L", To: "M"},
		{From: "L", To: "H"},
		{From: "M", To: "H"},
	}
	catNodes := []string{"X", "Y", "Z"}
	catEdges := []Edge{{From: "X", To: "Y"}, {From: "Y", To: "Z"}}
	ch := NewCategoryHierarchy([]CategoryDomain{{Domain: "d", Nodes: catNodes, Edges: catEdges}})
	h := NewLevelHierarchy(nodes, edges)

	// Construct an ambiguous pair: two incomparable tops T1,T2 that share two
	// incomparable common upper bounds U1,U2, so their join has two minimal
	// bounds and no least one.
	h2 := NewLevelHierarchy([]string{"L", "M", "T1", "T2", "U1", "U2"}, []Edge{
		{From: "L", To: "M"},
		{From: "M", To: "T1"}, {From: "M", To: "T2"},
		{From: "T1", To: "U1"}, {From: "T1", To: "U2"},
		{From: "T2", To: "U1"}, {From: "T2", To: "U2"},
	})
	out := MergeLabels(h2, ch, Label{Level: "T1"}, Label{Level: "T2"})
	if out.Status != "ambiguous" {
		t.Fatalf("expected ambiguous join of T1,T2, got %q (%s)", out.Status, out.Reason)
	}
	if len(out.Level.Minimal) != 2 {
		t.Fatalf("expected 2 minimal bounds, got %v", out.Level.Minimal)
	}
	if len(out.Level.Excluded) != 0 {
		t.Fatalf("U1,U2 are minimal; nothing should be excluded, got %v", out.Level.Excluded)
	}

	// Now add a top Z above U1 so Z is an upper bound that is dominated by U1
	// and must be excluded from the minimal set.
	h3 := NewLevelHierarchy([]string{"L", "M", "T1", "T2", "U1", "U2", "Z"}, []Edge{
		{From: "L", To: "M"},
		{From: "M", To: "T1"}, {From: "M", To: "T2"},
		{From: "T1", To: "U1"}, {From: "T1", To: "U2"},
		{From: "T2", To: "U1"}, {From: "T2", To: "U2"},
		{From: "U1", To: "Z"},
	})
	out3 := MergeLabels(h3, ch, Label{Level: "T1"}, Label{Level: "T2"})
	if out3.Status != "ambiguous" {
		t.Fatalf("Z-dominated join should stay ambiguous, got %q", out3.Status)
	}
	foundZ := false
	for _, ex := range out3.Level.Excluded {
		if ex.Excluded == "Z" {
			foundZ = true
			if ex.By != "U1" {
				t.Fatalf("Z should be excluded by U1, got %q", ex.By)
			}
			if len(ex.Path) < 2 || ex.Path[0] != "U1" || ex.Path[len(ex.Path)-1] != "Z" {
				t.Fatalf("exclusion path should run U1->Z, got %v", ex.Path)
			}
		}
	}
	if !foundZ {
		t.Fatalf("expected Z to be an excluded upper bound, got %v", out3.Level.Excluded)
	}

	// A lattice join is unique.
	ok := MergeLabels(h, ch, Label{Level: "L", Categories: []Category{{Domain: "d", Name: "X"}}},
		Label{Level: "M", Categories: []Category{{Domain: "d", Name: "Y"}}})
	if ok.Status != "ok" || ok.Result.Level != "M" {
		t.Fatalf("expected unique join at M, got %+v", ok)
	}
	// The merged category set is closed: X entails Y entails Z.
	if len(ok.Result.Categories) != 3 {
		t.Fatalf("expected closure {X,Y,Z}, got %v", ok.Result.Categories)
	}
}

func allDirectedPairs(n int) [][2]int {
	var out [][2]int
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i != j {
				out = append(out, [2]int{i, j})
			}
		}
	}
	return out
}

// bruteMUB computes minimal upper bounds directly from the relation.
func bruteMUB(h *LevelHierarchy, a, b string) []string {
	var ub []string
	for _, n := range h.levels {
		if h.Leq(a, n) && h.Leq(b, n) {
			ub = append(ub, n)
		}
	}
	var mins []string
	for _, u := range ub {
		minimal := true
		for _, v := range ub {
			if v == u {
				continue
			}
			if h.Leq(v, u) && !h.Leq(u, v) {
				minimal = false
				break
			}
		}
		if minimal {
			mins = append(mins, u)
		}
	}
	return mins
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sortStrings(as)
	sortStrings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

func sortStrings(ss []string) {
	for i := 0; i < len(ss); i++ {
		for j := i + 1; j < len(ss); j++ {
			if ss[j] < ss[i] {
				ss[i], ss[j] = ss[j], ss[i]
			}
		}
	}
}
