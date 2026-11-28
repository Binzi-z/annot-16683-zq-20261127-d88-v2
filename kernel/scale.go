package kernel

import (
	"fmt"
	"math/rand"
)

// ScaleConfig describes a synthetic hierarchy assembled from several disjoint
// sub-lattices plus a sparse set of "completion" seams.
//
// Each sub-lattice is a Boolean lattice on two generators (bottom < a, c <
// top), which is a genuine lattice: every pair inside it has a unique join.
// A seam connects one element of one sub-lattice to one element of another by
// giving them two fresh incomparable common upper bounds. That removal of a
// unique join is exactly how a lattice fragment becomes a non-lattice, so seam
// pairs are the ambiguous label pairs the scale check must report. Sub-lattices
// left without any seam stay mutually incompatible.
type ScaleConfig struct {
	Sublattices int // number of Boolean 2^2 sub-lattices
	Seams       int // number of sparse completion seams to add
	Seed        int64
}

// scaleLayout records the node names the generator uses.
type scaleLayout struct {
	nodes []string
	edges []Edge
	// ambiguousPairs are cross-seam pairs expected to have two minimal upper
	// bounds.
	ambiguousPairs []Pair
	// subTop is the top of each sub-lattice; subBottom its bottom.
	subTop    []string
	subBottom []string
	subA      []string
	subC      []string
}

func buildScaleLayout(cfg ScaleConfig) scaleLayout {
	var lay scaleLayout
	k := cfg.Sublattices
	if k < 1 {
		k = 1
	}
	for s := 0; s < k; s++ {
		b := fmt.Sprintf("S%d_B", s)
		a := fmt.Sprintf("S%d_A", s)
		c := fmt.Sprintf("S%d_C", s)
		t := fmt.Sprintf("S%d_T", s)
		lay.nodes = append(lay.nodes, b, a, c, t)
		lay.edges = append(lay.edges,
			Edge{From: b, To: a},
			Edge{From: b, To: c},
			Edge{From: a, To: t},
			Edge{From: c, To: t},
		)
		lay.subBottom = append(lay.subBottom, b)
		lay.subA = append(lay.subA, a)
		lay.subC = append(lay.subC, c)
		lay.subTop = append(lay.subTop, t)
	}

	rng := rand.New(rand.NewSource(cfg.Seed))
	for s := 0; s < cfg.Seams && k >= 2; s++ {
		// Pick two distinct sub-lattices to seam, deterministically from the rng.
		i := rng.Intn(k)
		j := rng.Intn(k)
		if i == j {
			j = (j + 1) % k
		}
		// Seam the "a" of one with the "c" of the other: a and c are
		// incomparable inside their own lattices, so no join exists yet.
		from := lay.subA[i]
		to := lay.subC[j]
		p := fmt.Sprintf("SEAM%d_P", s)
		q := fmt.Sprintf("SEAM%d_Q", s)
		lay.nodes = append(lay.nodes, p, q)
		lay.edges = append(lay.edges,
			Edge{From: from, To: p},
			Edge{From: from, To: q},
			Edge{From: to, To: p},
			Edge{From: to, To: q},
		)
		lay.ambiguousPairs = append(lay.ambiguousPairs, pairOf(from, to))
	}
	// De-duplicate edges while preserving a deterministic order.
	seen := make(map[Edge]bool)
	var edges []Edge
	for _, e := range lay.edges {
		if !seen[e] {
			seen[e] = true
			edges = append(edges, e)
		}
	}
	lay.edges = edges
	return lay
}

// BuildScaleNodes returns the generated node names.
func BuildScaleNodes(cfg ScaleConfig) []string { return buildScaleLayout(cfg).nodes }

// BuildScaleEdges returns the generated declared edges.
func BuildScaleEdges(cfg ScaleConfig) []Edge { return buildScaleLayout(cfg).edges }

// BuildScaleHierarchy returns the generated hierarchy's declared edges.
func BuildScaleHierarchy(cfg ScaleConfig) []Edge { return buildScaleLayout(cfg).edges }

// ScaleReport summarises the cost of recomputing merge results on a scale
// hierarchy.
type ScaleReport struct {
	Nodes         int `json:"nodes"`
	DeclaredEdges int `json:"declaredEdges"`
	Sublattices   int `json:"sublattices"`
	Seams         int `json:"seams"`
	// SampledPairs is how many level pairs the scale check joined.
	SampledPairs int `json:"sampledPairs"`
	// AmbiguousPairs have >1 minimal upper bound; IncompatiblePairs have none;
	// UniquePairs have exactly one.
	AmbiguousPairs    int `json:"ambiguousPairs"`
	IncompatiblePairs int `json:"incompatiblePairs"`
	UniquePairs       int `json:"uniquePairs"`
	// SeamPairsAmbiguous is how many declared seam pairs were confirmed
	// ambiguous by the join computation.
	SeamPairsAmbiguous int `json:"seamPairsAmbiguous"`
	// ClosureCells is n*n, the cost of a full relation rebuild.
	ClosureCells int `json:"closureCells"`
	// AffectedPairsAfterUpdate is the number of unordered pairs whose MUB
	// changed after one ancestor-only edge update.
	AffectedPairsAfterUpdate int `json:"affectedPairsAfterUpdate"`
	// IncrementalRows vs FullRows is the worst-case rebuild cost of the
	// single-edge update versus a full recompute.
	IncrementalRows int `json:"incrementalRows"`
	FullRows        int `json:"fullRows"`
	// UpdateCorrect confirms the incremental update matched a full rebuild.
	UpdateCorrect bool `json:"updateCorrect"`
}

// ScaleCheck builds the hierarchy, verifies the declared seams really are
// ambiguous, samples joins, and measures one ancestor-only update.
func ScaleCheck(cfg ScaleConfig, samplePairs int) ScaleReport {
	lay := buildScaleLayout(cfg)
	h := NewLevelHierarchy(lay.nodes, lay.edges)
	rep := ScaleReport{
		Nodes:         len(h.levels),
		DeclaredEdges: len(lay.edges),
		Sublattices:   cfg.Sublattices,
		Seams:         cfg.Seams,
		ClosureCells:  len(h.levels) * len(h.levels),
		SampledPairs:  samplePairs,
	}

	for _, p := range lay.ambiguousPairs {
		m := h.MUBOf(p.Left, p.Right)
		if len(m.Minimal) == 2 {
			rep.SeamPairsAmbiguous++
		}
	}

	rng := rand.New(rand.NewSource(cfg.Seed ^ 0x5eed))
	for s := 0; s < samplePairs && len(h.levels) >= 2; s++ {
		i := rng.Intn(len(h.levels))
		j := rng.Intn(len(h.levels))
		if i == j {
			continue
		}
		m := h.MUBOf(h.levels[i], h.levels[j])
		switch {
		case len(m.Minimal) == 0:
			rep.IncompatiblePairs++
		case len(m.Minimal) == 1:
			rep.UniquePairs++
		default:
			rep.AmbiguousPairs++
		}
	}

	// One ancestor-only update: add a containment edge from the bottom of
	// sub-lattice 0 to the top of the last sub-lattice. This is a single
	// ancestor change and its affected pairs / rebuild cost are reported.
	if cfg.Sublattices >= 1 {
		upd := NewIncrementalUpdater(h)
		changed := Edge{From: lay.subBottom[0], To: lay.subTop[len(lay.subTop)-1]}
		r := upd.Update(changed, false)
		rep.AffectedPairsAfterUpdate = r.AffectedPairCount
		rep.IncrementalRows = r.IncrementalRows
		rep.FullRows = r.FullRows
		rep.UpdateCorrect = r.Correct
	}
	return rep
}

// AssertScale checks the required scale properties and returns an error when
// they do not hold. Callers (tests) decide how to fail.
func AssertScale(cfg ScaleConfig, samplePairs int) (ScaleReport, error) {
	if cfg.Sublattices < 3 {
		return ScaleReport{}, fmt.Errorf("scale check wants at least 3 sub-lattices, got %d", cfg.Sublattices)
	}
	rep := ScaleCheck(cfg, samplePairs)
	if rep.Nodes != 4*cfg.Sublattices+2*cfg.Seams {
		return rep, fmt.Errorf("node count %d, want %d", rep.Nodes, 4*cfg.Sublattices+2*cfg.Seams)
	}
	if rep.SeamPairsAmbiguous != cfg.Seams {
		return rep, fmt.Errorf("expected all %d seams to be ambiguous, got %d", cfg.Seams, rep.SeamPairsAmbiguous)
	}
	if !rep.UpdateCorrect {
		return rep, fmt.Errorf("incremental update disagreed with full rebuild")
	}
	if rep.IncrementalRows > rep.FullRows {
		return rep, fmt.Errorf("incremental row cost %d exceeds full rebuild %d", rep.IncrementalRows, rep.FullRows)
	}
	if rep.IncompatiblePairs == 0 {
		return rep, fmt.Errorf("expected some incompatible pairs across unseamed sub-lattices")
	}
	return rep, nil
}
