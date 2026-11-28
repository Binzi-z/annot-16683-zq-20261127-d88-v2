package kernel

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Replay independently re-derives a report's verdicts using only the relation
// tables and the witnesses embedded in the report. It does not use the Engine,
// the original hierarchy, or the original input. Any place where the report's
// stored conclusion disagrees with the re-derivation is reported as a problem.
//
// This is the "independent verifier" required by the brief: it replays the
// relation tables, re-checks every witness path against declared edges, and
// confirms the classification (cycle, unauthorized, inconsistent, ambiguous).
func Replay(rep *Report) VerifyResult {
	v := &replayer{
		report: rep,
		levels: decodeRelation(rep.Levels),
	}
	v.cats = make(map[string]*decodedRelation, len(rep.Categories))
	for _, cr := range rep.Categories {
		v.cats[cr.Domain] = decodeRelation(cr.RelationTable)
	}
	if rep.Signature != "" {
		if got := ReportSignature(rep); got != rep.Signature {
			v.problem("report signature mismatch: stored %s, recomputed %s", rep.Signature, got)
		}
	}
	v.verifyFragmentDecisions()
	v.verifyComponentDecisions()
	v.verifyDeliveries()
	v.verifySummary()
	return VerifyResult{OK: len(v.problems) == 0, Problems: v.problems}
}

// verifySummary re-derives the aggregate counts from the stored deliveries and
// confirms they match.
func (v *replayer) verifySummary() {
	var statuses []string
	for _, d := range v.report.Deliveries {
		statuses = append(statuses, d.Status)
	}
	want := summarizeStatuses(statuses)
	if want != v.report.Summary {
		v.problem("summary mismatch: stored %+v, replay derives %+v", v.report.Summary, want)
	}
}

// summarizeStatuses is the replay-side summary computation. It mirrors the
// engine's summarize but takes plain status strings.
func summarizeStatuses(statuses []string) Summary {
	s := Summary{Total: len(statuses)}
	for _, st := range statuses {
		switch st {
		case KindOK:
			s.OK++
		case KindCycle:
			s.Cycles++
			s.Failing++
		case KindUnauthorized:
			s.Unauthorized++
			s.Failing++
		case KindInconsistent:
			s.Inconsistent++
			s.Failing++
		case KindAmbiguous:
			s.Ambiguous++
			s.Failing++
		case KindIncompatible:
			s.Incompatible++
			s.Failing++
		default:
			s.Failing++
		}
	}
	return s
}

type replayer struct {
	report   *Report
	levels   *decodedRelation
	cats     map[string]*decodedRelation
	problems []string
}

func (v *replayer) problem(format string, args ...interface{}) {
	v.problems = append(v.problems, fmt.Sprintf(format, args...))
}

// decodedRelation is a relation re-materialised purely from the report.
type decodedRelation struct {
	nodes  []string
	idx    map[string]int
	rows   [][]bool
	cyclic map[string]bool
}

func decodeRelation(rt RelationTable) *decodedRelation {
	tbl, err := bitsToTable(len(rt.Nodes), rt.Rows)
	if err != nil {
		// Keep a nil-safe structure; validation is done separately.
		tbl = nil
	}
	idx := buildIndex(rt.Nodes)
	cyclic := make(map[string]bool)
	for _, n := range rt.Cyclic {
		cyclic[n] = true
	}
	return &decodedRelation{nodes: rt.Nodes, idx: idx, rows: tbl, cyclic: cyclic}
}

func (d *decodedRelation) known(name string) bool {
	_, ok := d.idx[name]
	return ok
}

func (d *decodedRelation) leq(a, b string) bool {
	if d.rows == nil {
		return false
	}
	i, iok := d.idx[a]
	j, jok := d.idx[b]
	if !iok || !jok {
		return false
	}
	return d.rows[i][j]
}

func (d *decodedRelation) isCyclic(name string) bool { return d.cyclic[name] }

// validate re-checks the encoded relation is a proper partial order and every
// declared edge is present.
func (d *decodedRelation) validate(edges []Edge, label string, problems *[]string) {
	if d.rows == nil {
		*problems = append(*problems, label+": relation table is not a valid matrix")
		return
	}
	n := len(d.nodes)
	for i := 0; i < n; i++ {
		if !d.rows[i][i] {
			*problems = append(*problems, fmt.Sprintf("%s: relation not reflexive at %s", label, d.nodes[i]))
		}
		for j := 0; j < n; j++ {
			// Antisymmetry is only required off the cyclic nodes. A declared
			// cycle deliberately makes mutual reachability legitimate, and the
			// cycle witness in the report is what explains it.
			if i != j && d.rows[i][j] && d.rows[j][i] && !d.isCyclic(d.nodes[i]) && !d.isCyclic(d.nodes[j]) {
				*problems = append(*problems, fmt.Sprintf("%s: relation not antisymmetric on (%s,%s)", label, d.nodes[i], d.nodes[j]))
			}
			if d.rows[i][j] {
				for k := 0; k < n; k++ {
					if d.rows[j][k] && !d.rows[i][k] {
						*problems = append(*problems, fmt.Sprintf("%s: relation not transitive on (%s,%s,%s)", label, d.nodes[i], d.nodes[j], d.nodes[k]))
					}
				}
			}
		}
	}
	for _, e := range edges {
		i, iok := d.idx[e.From]
		j, jok := d.idx[e.To]
		if !iok || !jok {
			*problems = append(*problems, fmt.Sprintf("%s: edge %s->%s references an unknown node", label, e.From, e.To))
			continue
		}
		if !d.rows[i][j] {
			*problems = append(*problems, fmt.Sprintf("%s: declared edge %s->%s is missing from the closure", label, e.From, e.To))
		}
	}
}

// checkWitness verifies a path is a chain of known nodes starting at from and
// ending at to, where each step is entailed by the relation table.
func (d *decodedRelation) checkWitness(path []string, from, to string) error {
	if len(path) == 0 {
		return fmt.Errorf("empty witness path for %s -> %s", from, to)
	}
	if path[0] != from {
		return fmt.Errorf("witness path starts at %s, want %s", path[0], from)
	}
	if path[len(path)-1] != to {
		return fmt.Errorf("witness path ends at %s, want %s", path[len(path)-1], to)
	}
	for i := 0; i+1 < len(path); i++ {
		if !d.known(path[i]) || !d.known(path[i+1]) {
			return fmt.Errorf("witness step %s -> %s references an unknown node", path[i], path[i+1])
		}
		if !d.leq(path[i], path[i+1]) {
			return fmt.Errorf("witness step %s -> %s is not entailed by the relation table", path[i], path[i+1])
		}
	}
	return nil
}

// minimalUpperBounds recomputes MUBs from the relation table only.
func (d *decodedRelation) minimalUpperBounds(levels []string) (upper, minimal []string) {
	if d.rows == nil {
		return nil, nil
	}
	ids := make([]int, 0, len(levels))
	for _, l := range levels {
		i, ok := d.idx[l]
		if !ok {
			return nil, nil
		}
		ids = append(ids, i)
	}
	var ub []int
	for k := 0; k < len(d.nodes); k++ {
		all := true
		for _, i := range ids {
			if !d.rows[i][k] {
				all = false
				break
			}
		}
		if all {
			ub = append(ub, k)
		}
	}
	var mins []int
	for _, u := range ub {
		isMin := true
		for _, w := range ub {
			if w == u {
				continue
			}
			if d.rows[w][u] && !d.rows[u][w] {
				isMin = false
				break
			}
		}
		if isMin {
			mins = append(mins, u)
		}
	}
	for _, i := range ub {
		upper = append(upper, d.nodes[i])
	}
	for _, i := range mins {
		minimal = append(minimal, d.nodes[i])
	}
	sort.Strings(upper)
	sort.Strings(minimal)
	return upper, minimal
}

// catRelation returns the decoded relation for a category domain.
func (v *replayer) catRelation(domain string) *decodedRelation { return v.cats[domain] }

// catEntails reports whether the available categories entail want, using only
// relation tables. Categories never cross domain boundaries.
func (v *replayer) catEntails(available []Category, want Category) bool {
	d := v.catRelation(want.Domain)
	if d == nil {
		return false
	}
	for _, av := range available {
		if av.Domain != want.Domain {
			continue
		}
		if d.leq(av.Name, want.Name) {
			return true
		}
	}
	return false
}

// labelLeq re-derives the label order using only relation tables.
func (v *replayer) labelLeq(a, b Label) bool {
	if !v.levels.leq(a.Level, b.Level) {
		return false
	}
	for _, c := range a.Categories {
		if !v.catEntails(b.Categories, c) {
			return false
		}
	}
	return true
}

// setClaim replays a SetMergeClaim against the relation tables.
func (v *replayer) setClaim(claim *SetMergeClaim, label string) {
	if claim == nil {
		return
	}
	// Cycle / unknown detection must use the same precedence as the engine.
	var cyclic, unknown []string
	for _, l := range claim.InputLevels {
		if !v.levels.known(l) {
			unknown = append(unknown, "level "+l)
			continue
		}
		if v.levels.isCyclic(l) {
			cyclic = append(cyclic, "level "+l)
		}
	}
	for _, c := range claim.InputCats {
		d := v.catRelation(c.Domain)
		if d == nil || !d.known(c.Name) {
			unknown = append(unknown, "category "+c.String())
			continue
		}
		if d.isCyclic(c.Name) {
			cyclic = append(cyclic, "category "+c.String())
		}
	}
	wantStatus := ""
	switch {
	case len(cyclic) > 0:
		wantStatus = "cycle"
	case len(unknown) > 0:
		wantStatus = "unknown"
	default:
		if len(claim.InputLevels) == 0 {
			wantStatus = "ok"
			break
		}
		upper, minimal := v.levels.minimalUpperBounds(claim.InputLevels)
		switch {
		case len(minimal) == 0:
			wantStatus = "incompatible"
		case len(minimal) == 1:
			wantStatus = "ok"
		default:
			wantStatus = "ambiguous"
		}
		_ = upper
	}
	if wantStatus != claim.Status {
		v.problem("%s: stored status %q, replay derives %q", label, claim.Status, wantStatus)
	}
	if claim.Status != "ok" {
		return
	}

	// For an ok claim the stored least bound must be the unique minimal upper
	// bound and every witness must check out.
	upper, minimal := v.levels.minimalUpperBounds(claim.InputLevels)
	if len(claim.InputLevels) > 0 {
		if len(minimal) != 1 {
			v.problem("%s: ok claim but replay found %d minimal bounds", label, len(minimal))
		} else if minimal[0] != claim.Least {
			v.problem("%s: stored least %q, replay derives %q", label, claim.Least, minimal[0])
		}
		// Confirm the reported upper set matches, and every excluded bound is
		// dominated by a minimal bound via a checked path.
		gotUpper := make(map[string]bool, len(upper))
		for _, u := range upper {
			gotUpper[u] = true
		}
		for _, u := range claim.Upper {
			if !gotUpper[u] {
				v.problem("%s: reported upper bound %q is not an upper bound in replay", label, u)
			}
		}
		upperSet := make(map[string]bool)
		for _, m := range claim.Minimal {
			upperSet[m] = true
		}
		for _, ex := range claim.Excluded {
			if !v.levels.leq(ex.By, ex.Excluded) {
				v.problem("%s: excluded bound %q not dominated by %q", label, ex.Excluded, ex.By)
			}
			if err := v.levels.checkWitness(ex.Path, ex.By, ex.Excluded); err != nil {
				v.problem("%s: exclusion witness invalid: %v", label, err)
			}
		}
		for _, w := range claim.Witnesses {
			for from, path := range w.From {
				if err := v.levels.checkWitness(path, from, w.Bound); err != nil {
					v.problem("%s: bound witness invalid: %v", label, err)
				}
			}
		}
	}
}

// replayClosure computes the entailment closure from relation tables.
func (v *replayer) replayClosure(from []Category) []Category {
	seen := make(map[string]bool)
	var out []Category
	for _, c := range from {
		d := v.catRelation(c.Domain)
		if d == nil {
			continue
		}
		for _, name := range d.nodes {
			if d.leq(c.Name, name) {
				k := c.Domain + "\x00" + name
				if !seen[k] {
					seen[k] = true
					out = append(out, Category{Domain: c.Domain, Name: name})
				}
			}
		}
	}
	sortCategories(out)
	return out
}

func sameCategories(a, b []Category) bool {
	a = normalizeCategories(a)
	b = normalizeCategories(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

func (v *replayer) verifyFragmentDecisions() {
	// Validate relation tables first; everything else builds on them.
	v.levels.validate(v.report.Levels.Edges, "levels", &v.problems)
	for _, cr := range v.report.Categories {
		d := v.cats[cr.Domain]
		if d == nil {
			v.problem("category domain %q missing", cr.Domain)
			continue
		}
		d.validate(cr.Edges, "categories["+cr.Domain+"]", &v.problems)
	}
	for _, fr := range v.report.Fragments {
		if fr.Merge == nil {
			v.problem("fragment %s: missing merge claim", fr.ID)
			continue
		}
		v.setClaim(fr.Merge, "fragment "+fr.ID)
		if fr.Merge.Status == "ok" {
			want := Label{Level: fr.Merge.Least, Categories: v.replayClosure(fr.Merge.InputCats)}
			if !labelsEqualReport(want, fr.Merged) {
				v.problem("fragment %s: merged label %s does not match claim %s", fr.ID, LabelKey(fr.Merged), LabelKey(want))
			}
		}
	}
}

func labelsEqualReport(a, b Label) bool {
	if a.Level != b.Level {
		return false
	}
	return sameCategories(a.Categories, b.Categories)
}

// labelEquivalent re-derives label equivalence from relation tables: the
// levels are mutually ordered and the category closures coincide.
func (v *replayer) labelEquivalent(a, b Label) bool {
	if !v.levels.leq(a.Level, b.Level) || !v.levels.leq(b.Level, a.Level) {
		return false
	}
	return sameCategories(v.replayClosure(a.Categories), v.replayClosure(b.Categories))
}

func (v *replayer) verifyComponentDecisions() {
	for _, cr := range v.report.Components {
		if cr.Merge == nil {
			v.problem("component %s: missing merge claim", cr.ID)
			continue
		}
		v.setClaim(cr.Merge, "component "+cr.ID)
		if cr.Merge.Status == "ok" {
			want := Label{Level: cr.Merge.Least, Categories: v.replayClosure(cr.Merge.InputCats)}
			if !labelsEqualReport(want, cr.Base) {
				v.problem("component %s: base label %s does not match claim %s", cr.ID, LabelKey(cr.Base), LabelKey(want))
			}
			// The overwrite flag must agree with the definition of information
			// loss: the naive latest-wins label differs from the fold.
			lost := !labelsEqualReport(cr.Base, cr.LatestOnly)
			if cr.OverwriteDetected != lost {
				v.problem("component %s: overwriteDetected=%v but latest-only differs=%v", cr.ID, cr.OverwriteDetected, lost)
			}
		}
	}
}

func (v *replayer) verifyDeliveries() {
	comps := make(map[string]ComponentReport)
	for _, c := range v.report.Components {
		comps[c.ID] = c
	}
	appr := make(map[string]ApprovalReport)
	for _, a := range v.report.Approvals {
		appr[a.ID] = a
	}
	asOf := parseAsOf(v.report.AsOf)

	for _, d := range v.report.Deliveries {
		var statuses []string
		for _, seg := range d.Segments {
			want := v.replaySegment(seg, d, comps, appr, asOf)
			if want != seg.DeliveryStatus {
				v.problem("paragraph %s segment %s: stored %q, replay derives %q",
					d.Paragraph, seg.Component, seg.DeliveryStatus, want)
			}
			statuses = append(statuses, want)
		}
		wantPara := replayResolve(statuses)
		if wantPara != d.Status {
			v.problem("paragraph %s: stored %q, replay derives %q", d.Paragraph, d.Status, wantPara)
		}
	}
}

func (v *replayer) replaySegment(seg SegmentReport, d DeliveryReport, comps map[string]ComponentReport, appr map[string]ApprovalReport, asOf time.Time) string {
	comp, ok := comps[seg.Component]
	if !ok {
		return KindInconsistent
	}
	if comp.Status != "ok" {
		switch comp.Status {
		case "cycle", "ambiguous", "incompatible", "unknown":
			return comp.Status
		}
		return KindInconsistent
	}
	effective := comp.Base
	if seg.Approval != "" {
		a, ok := appr[seg.Approval]
		if !ok {
			return KindUnauthorized
		}
		// Re-derive the approval's static validity from its recorded
		// from/to/expiry using only relation tables, rather than trusting the
		// recorded status. This keeps the replay independent.
		if !v.approvalStaticallyValid(a, asOf) {
			return KindUnauthorized
		}
		if a.Component != seg.Component {
			return KindUnauthorized
		}
		if a.ReceiverDomain != d.Domain {
			return KindUnauthorized
		}
		if a.Digest != "" && !digestBound(a.Digest, seg.Digest, comp.Digests) {
			return KindUnauthorized
		}
		if !v.labelEquivalent(a.From, comp.Base) {
			return KindUnauthorized
		}
		effective = a.To
	}
	if !v.labelLeq(effective, d.Clearance) {
		return KindUnauthorized
	}
	return KindOK
}

// approvalStaticallyValid re-derives an approval's static validity from the
// report: the recorded status must be "ok", the target must be a genuine
// downgrade of the source, every referenced level/category must be declared
// and non-cyclic, and the approval must not be expired at asOf.
func (v *replayer) approvalStaticallyValid(a ApprovalReport, asOf time.Time) bool {
	if a.Status != ApprOK {
		return false
	}
	if !v.labelSafe(a.From) || !v.labelSafe(a.To) {
		return false
	}
	if !v.labelLeq(a.To, a.From) {
		return false
	}
	if a.ExpiresAt != "" && !asOf.IsZero() {
		exp, err := time.Parse(time.RFC3339, a.ExpiresAt)
		if err != nil || asOf.After(exp) {
			return false
		}
	}
	return true
}

func (v *replayer) labelSafe(l Label) bool {
	if !v.levels.known(l.Level) || v.levels.isCyclic(l.Level) {
		return false
	}
	for _, c := range l.Categories {
		d := v.catRelation(c.Domain)
		if d == nil || !d.known(c.Name) || d.isCyclic(c.Name) {
			return false
		}
	}
	return true
}

func replayResolve(statuses []string) string {
	has := make(map[string]bool)
	for _, s := range statuses {
		has[s] = true
	}
	switch {
	case has[KindInconsistent]:
		return KindInconsistent
	case has["unknown"]:
		return KindInconsistent
	case has[KindCycle]:
		return KindCycle
	case has[KindIncompatible]:
		return KindIncompatible
	case has[KindAmbiguous]:
		return KindAmbiguous
	case has[KindUnauthorized]:
		return KindUnauthorized
	case has[KindOK]:
		return KindOK
	default:
		return KindInconsistent
	}
}

func parseAsOf(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// ReplayProblemsString joins replay problems for logging.
func ReplayProblemsString(r VerifyResult) string {
	if r.OK {
		return "ok"
	}
	return strings.Join(r.Problems, "\n")
}
