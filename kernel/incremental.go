package kernel

import (
	"sort"
)

// Pair is an unordered pair of level names, normalised so Left <= Right
// lexicographically.
type Pair struct {
	Left  string `json:"left"`
	Right string `json:"right"`
}

func pairOf(a, b string) Pair {
	if a > b {
		a, b = b, a
	}
	return Pair{Left: a, Right: b}
}

// IncrementalReport describes what one ancestor-only update to the hierarchy
// changed in the merge derivation, and what a full rebuild would have cost.
type IncrementalReport struct {
	ChangedEdge Edge `json:"changedEdge"`
	Removed     bool `json:"removed"`
	// AffectedPairs are (i,j) whose minimal upper bound set changed.
	AffectedPairs []Pair `json:"affectedPairs"`
	// RebuiltNodes are levels whose closure row changed.
	RebuiltNodes []string `json:"rebuiltNodes"`
	// FullPairCount is the number of unordered pairs a full rebuild would
	// recompute; AffectedPairCount is how many actually changed.
	FullPairCount     int `json:"fullPairCount"`
	AffectedPairCount int `json:"affectedPairCount"`
	// FullRows and IncrementalRows sum the row widths processed by each
	// approach; the incremental path rewrites only the ancestor rows.
	FullRows        int `json:"fullRows"`
	IncrementalRows int `json:"incrementalRows"`
	// Correct compares the incrementally updated hierarchy against a full
	// rebuild; true means the two agree.
	Correct bool `json:"correct"`
}

// IncrementalUpdater applies single-ancestor edge updates to a base hierarchy.
// Each update mutates the working hierarchy in place, reusing every closure
// row above the changed edge's tail and recomputing only the affected rows.
type IncrementalUpdater struct {
	working *LevelHierarchy
}

// NewIncrementalUpdater builds an updater over a base hierarchy (which is not
// mutated).
func NewIncrementalUpdater(base *LevelHierarchy) *IncrementalUpdater {
	return &IncrementalUpdater{working: base}
}

// Hierarchy returns the current working hierarchy.
func (u *IncrementalUpdater) Hierarchy() *LevelHierarchy { return u.working }

// Update applies a single edge change (add when removed is false, delete when
// removed is true), updates the closure incrementally, and reports the
// affected pairs and rebuild cost.
func (u *IncrementalUpdater) Update(changed Edge, removed bool) IncrementalReport {
	h := u.working
	edges := applyEdgeChange(h.Edges, changed, removed)

	// Incremental closure: an edge From->To is stored as adj[From] += To, so
	// the rows that can change are exactly those of nodes that reach From.
	// Recompute only those ancestors' rows, reusing every other row.
	srcIdx, srcOK := h.idx[changed.From]
	dstIdx, dstOK := h.idx[changed.To]
	reach := cloneRows(h.reach)
	adj := cloneAdj(h.adj)
	if srcOK && dstOK {
		if removed {
			adj[srcIdx] = removeInt(adj[srcIdx], dstIdx)
		} else if !containsInt(adj[srcIdx], dstIdx) {
			adj[srcIdx] = append(adj[srcIdx], dstIdx)
			sort.Ints(adj[srcIdx])
		}
		incrementalClosure(h.idx, h.levels, adj, reach, changed.From)
	}

	full := NewLevelHierarchy(h.Nodes, edges)
	updated := levelHierarchyFromClosure(h.Nodes, edges, h.levels, h.idx, adj, reach)

	// Affected pairs: compare MUB sets before and after.
	var affectedPairs []Pair
	for i := 0; i < len(h.levels); i++ {
		for j := i; j < len(h.levels); j++ {
			before := h.MUBOf(h.levels[i], h.levels[j])
			after := updated.MUBOf(h.levels[i], h.levels[j])
			if !sameMUB(before, after) {
				affectedPairs = append(affectedPairs, pairOf(h.levels[i], h.levels[j]))
			}
		}
	}
	sort.Slice(affectedPairs, func(i, j int) bool {
		if affectedPairs[i].Left != affectedPairs[j].Left {
			return affectedPairs[i].Left < affectedPairs[j].Left
		}
		return affectedPairs[i].Right < affectedPairs[j].Right
	})

	var rebuilt []string
	for i := range h.levels {
		if !rowsEqual(h.reach[i], updated.reach[i]) {
			rebuilt = append(rebuilt, h.levels[i])
		}
	}

	n := len(h.levels)
	rep := IncrementalReport{
		ChangedEdge:       changed,
		Removed:           removed,
		AffectedPairs:     affectedPairs,
		RebuiltNodes:      rebuilt,
		FullPairCount:     n * (n + 1) / 2,
		AffectedPairCount: len(affectedPairs),
		FullRows:          n * n,
		IncrementalRows:   ancestorRowCount(h, changed) * n,
		Correct:           updated.signatureEqual(full),
	}
	u.working = updated
	return rep
}

// incrementalClosure recomputes reach for every ancestor of src (nodes i with
// reach[i][src], including src itself). Adding or removing an edge src->dst can
// only change rows whose node can reach src, so those are the only rows we
// touch.
func incrementalClosure(idx map[string]int, levels []string, adj [][]int, reach [][]bool, src string) {
	si, sok := idx[src]
	if !sok {
		return
	}
	var ancestors []int
	for i := range levels {
		if reach[i][si] {
			ancestors = append(ancestors, i)
		}
	}
	for _, a := range ancestors {
		row := make([]bool, len(levels))
		row[a] = true
		stack := []int{a}
		for len(stack) > 0 {
			x := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, y := range adj[x] {
				if !row[y] {
					row[y] = true
					stack = append(stack, y)
				}
			}
		}
		reach[a] = row
	}
}

func ancestorRowCount(h *LevelHierarchy, changed Edge) int {
	si, ok := h.idx[changed.From]
	if !ok {
		return 0
	}
	count := 0
	for i := range h.levels {
		if h.reach[i][si] {
			count++
		}
	}
	return count
}

func cloneRows(r [][]bool) [][]bool {
	out := make([][]bool, len(r))
	for i := range r {
		out[i] = append([]bool(nil), r[i]...)
	}
	return out
}

func cloneAdj(a [][]int) [][]int {
	out := make([][]int, len(a))
	for i := range a {
		out[i] = append([]int(nil), a[i]...)
	}
	return out
}

func removeInt(xs []int, x int) []int {
	out := xs[:0]
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func applyEdgeChange(edges []Edge, changed Edge, removed bool) []Edge {
	var out []Edge
	for _, e := range edges {
		if e == changed {
			continue
		}
		out = append(out, e)
	}
	if !removed {
		out = append(out, changed)
	}
	return out
}

func sameMUB(a, b MUB) bool {
	if len(a.Minimal) != len(b.Minimal) {
		return false
	}
	for i := range a.Minimal {
		if len(a.Minimal[i]) != len(b.Minimal[i]) || a.Minimal[i][0] != b.Minimal[i][0] {
			return false
		}
	}
	return true
}

func rowsEqual(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// signatureEqual compares two hierarchies by their closure matrices.
func (h *LevelHierarchy) signatureEqual(o *LevelHierarchy) bool {
	if len(h.levels) != len(o.levels) {
		return false
	}
	for i := range h.levels {
		if h.levels[i] != o.levels[i] {
			return false
		}
		if !rowsEqual(h.reach[i], o.reach[i]) {
			return false
		}
	}
	return true
}
