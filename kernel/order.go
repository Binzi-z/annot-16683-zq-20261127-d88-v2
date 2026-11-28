package kernel

import "sort"

// LevelHierarchy is the abstract confidentiality partial order used to compare
// security levels. Edges go "up" in restriction: an edge a -> b declares
// that a <= b. The hierarchy is a partial order, so it may be a lattice, a
// join-semilattice, or merely a poset with no least upper bounds for some
// pairs.
type LevelHierarchy struct {
	Nodes []string `json:"nodes"`
	Edges []Edge   `json:"edges"`

	idx       map[string]int
	adj       [][]int
	reach     [][]bool
	levels    []string
	table     [][]bool
	cyclic    []bool
	cycles    [][]string
	mu        map[[2]int]MUB
	muOK      map[[2]int]bool
	signature string
}

// MUB is the set of minimal upper bounds of an unordered pair of levels.
type MUB struct {
	UpperBounds [][]string `json:"upperBounds"`
	Minimal     [][]string `json:"minimal"`
	Unique      bool       `json:"unique"`
	Least       string     `json:"least,omitempty"`
}

// NewLevelHierarchy builds a hierarchy and its reflexive-transitive closure.
func NewLevelHierarchy(nodes []string, edges []Edge) *LevelHierarchy {
	levels := sortedUnique(nodes)
	idx := buildIndex(levels)
	adj := computeAdj(len(levels), edges, idx)
	reach := computeReach(len(levels), adj)
	return levelHierarchyFromClosure(nodes, edges, levels, idx, adj, reach)
}

// levelHierarchyFromClosure assembles a hierarchy from a precomputed closure.
// It is the entry point used by incremental updates, which reuse unaffected
// rows rather than recomputing the whole relation.
func levelHierarchyFromClosure(nodes []string, edges []Edge, levels []string, idx map[string]int, adj [][]int, reach [][]bool) *LevelHierarchy {
	h := &LevelHierarchy{
		Nodes:  append([]string(nil), nodes...),
		Edges:  append([]Edge(nil), edges...),
		levels: levels,
		idx:    idx,
		adj:    adj,
		reach:  reach,
		table:  reach,
	}
	n := len(levels)
	comps, comp := stronglyConnected(n, h.adj)
	h.cycles, h.cyclic = cycleWitnesses(n, h.adj, levels, comps, comp)
	h.mu = make(map[[2]int]MUB)
	h.muOK = make(map[[2]int]bool)
	return h
}

// Levels returns the sorted list of level names.
func (h *LevelHierarchy) Levels() []string { return h.levels }

// Index returns the dense index for a level name.
func (h *LevelHierarchy) Index(name string) (int, bool) {
	i, ok := h.idx[name]
	return i, ok
}

// Cyclic reports whether a node participates in a cycle.
func (h *LevelHierarchy) Cyclic(name string) bool {
	i, ok := h.idx[name]
	return ok && h.cyclic[i]
}

// CycleWitnesses returns witness cycles for the hierarchy, each a path whose
// first and last elements are equal and whose steps are declared edges.
func (h *LevelHierarchy) CycleWitnesses() [][]string { return h.cycles }

// Cycles returns the hierarchy's witness cycles (a level entailment order must
// be acyclic; any cycle is fatal).
func (h *LevelHierarchy) Cycles() [][]string { return h.cycles }

// MinimalNames flattens the minimal-upper-bound sets to names for tests and
// reporting.
func (m MUB) MinimalNames() []string {
	out := make([]string, len(m.Minimal))
	for i, mm := range m.Minimal {
		out[i] = mm[0]
	}
	return out
}

// Table returns the reflexive-transitive closure as a boolean matrix in the
// sorted level order. Row i, column j is true iff level i <= level j.
func (h *LevelHierarchy) Table() [][]bool { return h.table }

// tableBits encodes the relation as rows of '0'/'1'.
func (h *LevelHierarchy) tableBits() []string { return tableToBits(h.table) }

// Leq reports whether a <= b.
func (h *LevelHierarchy) Leq(a, b string) bool {
	i, ok := h.idx[a]
	if !ok {
		return false
	}
	j, ok := h.idx[b]
	if !ok {
		return false
	}
	return h.reach[i][j]
}

// Relation returns the closure matrix restricted to names.
func (h *LevelHierarchy) Relation() [][]bool { return h.reach }

// MUBSet is the set of minimal upper bounds of an arbitrary set of levels.
type MUBSet struct {
	Upper   []string
	Minimal []string
	Unique  bool
	Least   string
}

// MUBOfSet computes the minimal upper bounds of an arbitrary set of levels.
// Joining a whole set directly (rather than pairwise) is important on a poset
// that is not a join-semilattice, because pairwise joins can depend on order.
func (h *LevelHierarchy) MUBOfSet(levels []string) MUBSet {
	var ids []int
	seen := make(map[int]bool, len(levels))
	for _, l := range levels {
		if i, ok := h.idx[l]; ok && !seen[i] {
			seen[i] = true
			ids = append(ids, i)
		}
	}
	if len(ids) == 0 {
		return MUBSet{}
	}
	var ubIdx []int
	for k := 0; k < len(h.levels); k++ {
		all := true
		for _, i := range ids {
			if !h.reach[i][k] {
				all = false
				break
			}
		}
		if all {
			ubIdx = append(ubIdx, k)
		}
	}
	var minimal []int
	for _, u := range ubIdx {
		isMin := true
		for _, v := range ubIdx {
			if v == u {
				continue
			}
			if h.reach[v][u] && !h.reach[u][v] {
				isMin = false
				break
			}
		}
		if isMin {
			minimal = append(minimal, u)
		}
	}
	res := MUBSet{
		Upper:   make([]string, len(ubIdx)),
		Minimal: make([]string, len(minimal)),
	}
	for k, u := range ubIdx {
		res.Upper[k] = h.levels[u]
	}
	for k, u := range minimal {
		res.Minimal[k] = h.levels[u]
	}
	sort.Strings(res.Upper)
	sort.Strings(res.Minimal)
	res.Unique = len(minimal) == 1
	if res.Unique {
		res.Least = h.levels[minimal[0]]
	}
	return res
}

// MUBOf computes the minimal upper bounds of the unordered pair {a, b}.
// Results are memoised.
func (h *LevelHierarchy) MUBOf(a, b string) MUB {
	i, iok := h.idx[a]
	j, jok := h.idx[b]
	if !iok || !jok {
		return MUB{}
	}
	if j < i {
		i, j = j, i
	}
	key := [2]int{i, j}
	if h.muOK[key] {
		return h.mu[key]
	}
	res := h.computeMUB(i, j)
	h.mu[key] = res
	h.muOK[key] = true
	return res
}

func (h *LevelHierarchy) computeMUB(i, j int) MUB {
	// Intersection of the upward closures is the upper-bound set.
	var ubIdx []int
	for k := 0; k < len(h.levels); k++ {
		if h.reach[i][k] && h.reach[j][k] {
			ubIdx = append(ubIdx, k)
		}
	}
	var minimal []int
	for _, u := range ubIdx {
		isMin := true
		for _, v := range ubIdx {
			if v == u {
				continue
			}
			// v is strictly below u when v <= u and not (u <= v).
			if h.reach[v][u] && !h.reach[u][v] {
				isMin = false
				break
			}
		}
		if isMin {
			minimal = append(minimal, u)
		}
	}
	upper := make([][]string, len(ubIdx))
	for k, u := range ubIdx {
		upper[k] = []string{h.levels[u]}
	}
	mins := make([][]string, len(minimal))
	for k, u := range minimal {
		mins[k] = []string{h.levels[u]}
	}
	res := MUB{
		UpperBounds: upper,
		Minimal:     mins,
		Unique:      len(minimal) == 1,
	}
	if res.Unique {
		res.Least = h.levels[minimal[0]]
	}
	return res
}
