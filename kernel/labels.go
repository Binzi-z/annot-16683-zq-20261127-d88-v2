package kernel

import (
	"fmt"
	"sort"
	"strings"
)

// Label is a security label: a confidentiality level plus a set of
// content categories. Categories are domain qualified, so two categories only
// describe the same concept when both the word and the domain match.
type Label struct {
	Level      string     `json:"level"`
	Categories []Category `json:"categories"`
}

// Normalized returns a copy with categories sorted and de-duplicated.
func (l Label) Normalized() Label {
	return Label{Level: l.Level, Categories: normalizeCategories(l.Categories)}
}

func normalizeCategories(cs []Category) []Category {
	seen := make(map[string]bool, len(cs))
	out := make([]Category, 0, len(cs))
	for _, c := range cs {
		k := c.key()
		if !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	sortCategories(out)
	return out
}

// categorySet returns a set keyed by domain+name.
func categorySet(cs []Category) map[string]bool {
	m := make(map[string]bool, len(cs))
	for _, c := range cs {
		m[c.key()] = true
	}
	return m
}

// LabelKey is a canonical, comparable encoding of a label.
func LabelKey(l Label) string {
	n := l.Normalized()
	var b strings.Builder
	b.WriteString(n.Level)
	for _, c := range n.Categories {
		b.WriteString("|")
		b.WriteString(c.Domain)
		b.WriteString(":")
		b.WriteString(c.Name)
	}
	return b.String()
}

// Exclusion records an upper bound that was ruled out because a strictly
// smaller minimal upper bound dominates it.
type Exclusion struct {
	Excluded  string   `json:"excluded"`
	By        string   `json:"by"`
	Path      []string `json:"path"`      // declared-edge path By -> Excluded
	FromLeft  []string `json:"fromLeft"`  // declared-edge path left -> Excluded
	FromRight []string `json:"fromRight"` // declared-edge path right -> Excluded
}

// MinimalBoundWitness proves a minimal upper bound is an upper bound of both
// inputs.
type MinimalBoundWitness struct {
	Bound     string   `json:"bound"`
	FromLeft  []string `json:"fromLeft"`
	FromRight []string `json:"fromRight"`
}

// LevelMerge is the outcome of joining two levels.
type LevelMerge struct {
	Left       string                `json:"left"`
	Right      string                `json:"right"`
	Status     string                `json:"status"` // ok | ambiguous | incompatible | cycle | unknown
	Least      string                `json:"least,omitempty"`
	Minimal    []string              `json:"minimal"`
	Upper      []string              `json:"upperBounds"`
	Excluded   []Exclusion           `json:"excluded"`
	Witnesses  []MinimalBoundWitness `json:"witnesses"`
	JFromLeft  []string              `json:"leastFromLeft,omitempty"`
	JFromRight []string              `json:"leastFromRight,omitempty"`
	Reason     string                `json:"reason,omitempty"`
}

// CategoryMerge is the outcome of joining two category sets.
type CategoryMerge struct {
	Union        []Category `json:"union"`
	Closure      []Category `json:"closure"`
	Incompatible []Category `json:"incompatible,omitempty"`
	Status       string     `json:"status"` // ok | cycle | unknown
}

// MergeOutcome is the complete result of merging two labels.
type MergeOutcome struct {
	Level    LevelMerge    `json:"level"`
	Category CategoryMerge `json:"categories"`
	Result   Label         `json:"result"`
	Status   string        `json:"status"` // ok | ambiguous | incompatible | cycle | unknown
	Reason   string        `json:"reason,omitempty"`
}

// Path returns a declared-edge path from one level to another, or nil.
func (h *LevelHierarchy) Path(from, to string) []string {
	i, iok := h.idx[from]
	j, jok := h.idx[to]
	if !iok || !jok {
		return nil
	}
	p := findPath(h.adj, i, j)
	if p == nil {
		return nil
	}
	out := make([]string, len(p))
	for k, x := range p {
		out[k] = h.levels[x]
	}
	return out
}

// Path returns a declared-edge path in the category domain, or nil.
func (d *CategoryDomain) Path(from, to string) []string {
	i, iok := d.idx[from]
	j, jok := d.idx[to]
	if !iok || !jok {
		return nil
	}
	p := findPath(d.adj, i, j)
	if p == nil {
		return nil
	}
	out := make([]string, len(p))
	for k, x := range p {
		out[k] = d.names[x]
	}
	return out
}

// mergeLevels joins two confidentiality levels under the hierarchy's partial
// order, reporting ambiguity, exclusion and cycle/unknown errors.
func mergeLevels(h *LevelHierarchy, left, right string) LevelMerge {
	out := LevelMerge{Left: left, Right: right}
	if !h.Cyclic(left) && !h.Cyclic(right) {
		// fallthrough to normal analysis
	} else {
		out.Status = "cycle"
		var bad []string
		if h.Cyclic(left) {
			bad = append(bad, left)
		}
		if h.Cyclic(right) {
			bad = append(bad, right)
		}
		out.Reason = fmt.Sprintf("level(s) %s lie on an entailment cycle", strings.Join(bad, ", "))
		return out
	}
	_, lok := h.idx[left]
	_, rok := h.idx[right]
	if !lok || !rok {
		out.Status = "unknown"
		var bad []string
		if !lok {
			bad = append(bad, left)
		}
		if !rok {
			bad = append(bad, right)
		}
		out.Reason = fmt.Sprintf("undeclared level(s): %s", strings.Join(bad, ", "))
		return out
	}

	m := h.MUBOf(left, right)
	out.Minimal = make([]string, 0, len(m.Minimal))
	for _, mm := range m.Minimal {
		out.Minimal = append(out.Minimal, mm[0])
	}
	out.Upper = make([]string, 0, len(m.UpperBounds))
	for _, u := range m.UpperBounds {
		out.Upper = append(out.Upper, u[0])
	}
	sort.Strings(out.Minimal)
	sort.Strings(out.Upper)

	if len(out.Minimal) == 0 {
		out.Status = "incompatible"
		out.Reason = fmt.Sprintf("levels %q and %q share no common upper bound", left, right)
		return out
	}

	minimalSet := make(map[string]bool, len(out.Minimal))
	for _, mm := range out.Minimal {
		minimalSet[mm] = true
	}
	for _, u := range out.Upper {
		if minimalSet[u] {
			continue
		}
		by := ""
		for _, mm := range out.Minimal {
			if h.Leq(mm, u) {
				by = mm
				break
			}
		}
		if by == "" {
			continue
		}
		out.Excluded = append(out.Excluded, Exclusion{
			Excluded:  u,
			By:        by,
			Path:      h.Path(by, u),
			FromLeft:  h.Path(left, u),
			FromRight: h.Path(right, u),
		})
	}

	for _, mm := range out.Minimal {
		out.Witnesses = append(out.Witnesses, MinimalBoundWitness{
			Bound:     mm,
			FromLeft:  h.Path(left, mm),
			FromRight: h.Path(right, mm),
		})
	}

	if m.Unique {
		out.Status = "ok"
		out.Least = m.Least
		out.JFromLeft = h.Path(left, m.Least)
		out.JFromRight = h.Path(right, m.Least)
		return out
	}

	out.Status = "ambiguous"
	out.Reason = fmt.Sprintf("levels %q and %q have %d incomparable minimal upper bounds: %s",
		left, right, len(out.Minimal), strings.Join(out.Minimal, ", "))
	return out
}

// mergeCategories joins category sets, detecting entailment cycles and
// unknown categories.
func mergeCategories(ch *CategoryHierarchy, left, right []Category) CategoryMerge {
	union := normalizeCategories(append(append([]Category{}, left...), right...))
	out := CategoryMerge{Union: union}

	var cycleHits []string
	var unknown []string
	for _, c := range union {
		if !ch.Known(c) {
			unknown = append(unknown, c.String())
			continue
		}
		if ch.IsCyclic(c) {
			cycleHits = append(cycleHits, c.String())
		}
	}
	if len(cycleHits) > 0 {
		out.Status = "cycle"
		return out
	}
	if len(unknown) > 0 {
		out.Status = "unknown"
		sort.Strings(unknown)
		out.Incompatible = union // surfaced for the caller's explanation
		return out
	}
	out.Closure = ch.EntailmentClosure(union)
	out.Status = "ok"
	return out
}

// MergeLabels computes the principal (least) join of two labels. When the
// level order has no unique least upper bound the outcome is reported as
// ambiguous and the result label is left empty; the caller must not silently
// pick a candidate.
func MergeLabels(h *LevelHierarchy, ch *CategoryHierarchy, a, b Label) MergeOutcome {
	lm := mergeLevels(h, a.Level, b.Level)
	cm := mergeCategories(ch, a.Categories, b.Categories)
	out := MergeOutcome{Level: lm, Category: cm}

	// Fatal conditions dominate: a cycle or undeclared name invalidates every
	// conclusion, and merges of those labels must never be trusted.
	switch {
	case lm.Status == "cycle" || cm.Status == "cycle":
		out.Status = "cycle"
		out.Reason = joinNonEmpty(lm.Reason, cycleReason(cm))
	case lm.Status == "unknown" || cm.Status == "unknown":
		out.Status = "unknown"
		out.Reason = joinNonEmpty(lm.Reason, unknownReason(cm))
	case lm.Status == "incompatible":
		out.Status = "incompatible"
		out.Reason = lm.Reason
	case lm.Status == "ambiguous":
		out.Status = "ambiguous"
		out.Reason = lm.Reason
	default:
		out.Status = "ok"
		out.Result = Label{Level: lm.Least, Categories: cm.Closure}.Normalized()
	}
	return out
}

func cycleReason(cm CategoryMerge) string {
	if cm.Status != "cycle" {
		return ""
	}
	return "category entailment cycle detected on the merged category set"
}

func unknownReason(cm CategoryMerge) string {
	if cm.Status != "unknown" {
		return ""
	}
	var names []string
	for _, c := range cm.Union {
		names = append(names, c.String())
	}
	return "undeclared category domain or category among: " + strings.Join(names, ", ")
}

func joinNonEmpty(parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "; ")
}
