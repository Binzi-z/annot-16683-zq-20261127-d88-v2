package kernel

import (
	"fmt"
	"sort"
	"time"
)

// Engine holds a fully validated input and the derived closures. It is safe
// for read-only reuse; every review call allocates fresh results.
type Engine struct {
	input      Input
	levels     *LevelHierarchy
	categories *CategoryHierarchy
	asOf       time.Time

	approvalByID map[string]ApprovalInput
}

// NewEngine validates the input's shape and constructs the hierarchy engines.
// Structural problems (unknown references, dangling fragments) are surfaced
// as an error because they make the archive malformed rather than merely
// violating policy.
func NewEngine(in Input) (*Engine, error) {
	e := &Engine{
		input:        in,
		levels:       NewLevelHierarchy(in.Levels.Nodes, in.Levels.Edges),
		approvalByID: make(map[string]ApprovalInput),
	}
	domains := make([]CategoryDomain, len(in.CategoryDomains))
	for i, d := range in.CategoryDomains {
		domains[i] = CategoryDomain{Domain: d.Domain, Nodes: d.Nodes, Edges: d.Edges}
	}
	e.categories = NewCategoryHierarchy(domains)
	if in.AsOf != "" {
		t, err := time.Parse(time.RFC3339, in.AsOf)
		if err != nil {
			return nil, fmt.Errorf("asOf %q is not RFC3339: %w", in.AsOf, err)
		}
		e.asOf = t
	}
	for _, a := range in.Approvals {
		if _, dup := e.approvalByID[a.ID]; dup {
			return nil, fmt.Errorf("duplicate approval id %q", a.ID)
		}
		e.approvalByID[a.ID] = a
	}
	return e, nil
}

// Levels exposes the level hierarchy.
func (e *Engine) Levels() *LevelHierarchy { return e.levels }

// Categories exposes the category hierarchy.
func (e *Engine) Categories() *CategoryHierarchy { return e.categories }

// accumulate fragments across batches. The latest version is retained for the
// naive comparison, while the fold joins every version.
type fragmentState struct {
	versions []FragmentVersion
	levels   []string
	cats     []Category
}

func (e *Engine) accumulate() (map[string]*fragmentState, []string) {
	state := make(map[string]*fragmentState)
	var order []string
	for _, b := range e.input.Batches {
		for _, im := range b.Imports {
			st := state[im.Fragment]
			if st == nil {
				st = &fragmentState{}
				state[im.Fragment] = st
				order = append(order, im.Fragment)
			}
			st.versions = append(st.versions, FragmentVersion{Batch: b.ID, Label: im.Label, Digest: im.Digest})
			st.levels = append(st.levels, im.Label.Level)
			st.cats = append(st.cats, im.Label.Categories...)
		}
	}
	return state, order
}

// fragmentReports builds a report per fragment, folding all versions in batch
// order.
func (e *Engine) fragmentReports() (map[string]FragmentReport, []string) {
	state, order := e.accumulate()
	out := make(map[string]FragmentReport)
	for _, fid := range order {
		st := state[fid]
		rep := FragmentReport{ID: fid, Versions: st.versions}
		rep.LatestOnly = st.versions[len(st.versions)-1].Label.Normalized()

		claim := e.setMergeClaim(st.levels, st.cats)
		rep.Merge = &claim
		rep.Status = claim.Status
		rep.Detail = claim.Reason
		if claim.Status == "ok" {
			rep.Merged = Label{Level: claim.Least, Categories: e.categories.EntailmentClosure(claim.InputCats)}.Normalized()
		}

		naive := st.versions[len(st.versions)-1].Label.Normalized()
		rep.OverwriteDetected, rep.OverwriteDetail = overwriteLost(rep.Merged, naive, rep.Status, st.versions[len(st.versions)-1])
		out[fid] = rep
	}
	return out, order
}

// overwriteLost reports whether keeping only the latest version dropped
// confidentiality relative to the correct fold. It explains what was lost.
func overwriteLost(merged, naive Label, status string, latest FragmentVersion) (bool, string) {
	if status != "ok" {
		return false, ""
	}
	var droppedLevels []string
	var droppedCats []string
	nm := make(map[string]bool)
	for _, c := range naive.Categories {
		nm[c.key()] = true
	}
	for _, c := range merged.Categories {
		if !nm[c.key()] {
			droppedCats = append(droppedCats, c.String())
		}
	}
	if merged.Level != naive.Level {
		droppedLevels = append(droppedLevels, fmt.Sprintf("level %q instead of %q", naive.Level, merged.Level))
	}
	if len(droppedLevels) == 0 && len(droppedCats) == 0 {
		return false, ""
	}
	msg := fmt.Sprintf("latest-wins (batch %s) kept %s", latest.Batch, LabelKey(naive))
	if len(droppedLevels) > 0 {
		msg += "; " + joinStrings(droppedLevels, ", ")
	}
	if len(droppedCats) > 0 {
		msg += "; dropped categories " + joinStrings(droppedCats, ", ")
	}
	return true, msg
}

// categoryUnion returns the plain (non-closed) union of category sets.
func categoryUnion(cs []Category) []Category { return normalizeCategories(cs) }

// setMergeClaim computes the join of a set of levels and the union/closure of
// their categories, producing replayable witnesses.
func (e *Engine) setMergeClaim(levels []string, cats []Category) SetMergeClaim {
	claim := SetMergeClaim{InputLevels: append([]string(nil), levels...), InputCats: categoryUnion(cats)}

	// Deterministic precedence: any cycle is fatal and dominates; otherwise any
	// undeclared name is fatal. The replay verifier uses the same precedence.
	var cyclicNames, unknownNames []string
	for _, l := range levels {
		if _, ok := e.levels.idx[l]; !ok {
			unknownNames = append(unknownNames, "level "+l)
			continue
		}
		if e.levels.Cyclic(l) {
			cyclicNames = append(cyclicNames, "level "+l)
		}
	}
	for _, c := range claim.InputCats {
		if !e.categories.Known(c) {
			unknownNames = append(unknownNames, "category "+c.String())
			continue
		}
		if e.categories.IsCyclic(c) {
			cyclicNames = append(cyclicNames, "category "+c.String())
		}
	}
	if len(cyclicNames) > 0 {
		claim.Status = "cycle"
		claim.Reason = joinStrings(dedupeStrings(cyclicNames), ", ") + " lie on an entailment cycle"
		return claim
	}
	if len(unknownNames) > 0 {
		claim.Status = "unknown"
		claim.Reason = "undeclared: " + joinStrings(dedupeStrings(unknownNames), ", ")
		return claim
	}

	ms := e.levels.MUBOfSet(levels)
	claim.Minimal = ms.Minimal
	claim.Upper = ms.Upper

	if len(levels) == 0 {
		claim.Status = "ok"
		return claim
	}
	if len(ms.Minimal) == 0 {
		claim.Status = "incompatible"
		claim.Reason = fmt.Sprintf("levels %s share no common upper bound", joinStrings(levels, ", "))
		return claim
	}
	minSet := make(map[string]bool, len(ms.Minimal))
	for _, m := range ms.Minimal {
		minSet[m] = true
	}
	for _, u := range ms.Upper {
		if minSet[u] {
			continue
		}
		for _, m := range ms.Minimal {
			if e.levels.Leq(m, u) {
				claim.Excluded = append(claim.Excluded, Exclusion{
					Excluded: u,
					By:       m,
					Path:     e.levels.Path(m, u),
				})
				break
			}
		}
	}
	for _, m := range ms.Minimal {
		w := SetWitness{Bound: m, From: make(map[string][]string)}
		for _, l := range dedupePreserve(levels) {
			w.From[l] = e.levels.Path(l, m)
		}
		claim.Witnesses = append(claim.Witnesses, w)
	}

	if ms.Unique {
		claim.Status = "ok"
		claim.Least = ms.Least
		return claim
	}
	claim.Status = "ambiguous"
	claim.Reason = fmt.Sprintf("levels %s have %d incomparable minimal upper bounds: %s",
		joinStrings(dedupePreserve(levels), ", "), len(ms.Minimal), joinStrings(ms.Minimal, ", "))
	return claim
}

func dedupePreserve(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// componentReports builds a report for each declared component. A component's
// base label is the fold of all versions of all its fragments.
func (e *Engine) componentReports(frag map[string]FragmentReport) (map[string]ComponentReport, []string) {
	out := make(map[string]ComponentReport)
	var ids []string
	for _, c := range e.input.Components {
		ids = append(ids, c.ID)
		var allLevels []string
		var allCats []Category
		var naiveLevels []string
		var naiveCats []Category
		var unresolved []string
		var digests []string
		digestHash := newDigest()
		for _, fid := range c.Fragments {
			fr, ok := frag[fid]
			if !ok {
				// Fragment declared in a component but never imported: treat as
				// an undeclared reference. Report it rather than ignore it.
				fr = FragmentReport{ID: fid, Status: "unknown"}
			}
			digestHash.add(fid + "=" + digestOfVersions(fr.Versions))
			for _, v := range fr.Versions {
				if v.Digest != "" {
					digests = append(digests, v.Digest)
				}
			}
			if fr.Status == "" || fr.Status == "unknown" {
				// A component referencing a fragment that was never imported (or
				// that carries an unresolved label) cannot have a valid base.
				unresolved = append(unresolved, fid)
			}
			for _, v := range fr.Versions {
				allLevels = append(allLevels, v.Label.Level)
				allCats = append(allCats, v.Label.Categories...)
			}
			naiveLevels = append(naiveLevels, fr.LatestOnly.Level)
			naiveCats = append(naiveCats, fr.LatestOnly.Categories...)
		}
		rep := ComponentReport{ID: c.ID, Fragments: c.Fragments, Digest: digestHash.sum(), Digests: sortedUnique(digests)}

		claim := e.setMergeClaim(allLevels, allCats)
		if len(unresolved) > 0 && claim.Status == "ok" {
			claim.Status = "unknown"
			claim.Reason = fmt.Sprintf("component references fragment(s) with no imported version: %s", joinStrings(unresolved, ", "))
		}
		rep.Merge = &claim
		rep.Status = claim.Status
		rep.Detail = claim.Reason
		if claim.Status == "ok" {
			rep.Base = Label{Level: claim.Least, Categories: e.categories.EntailmentClosure(claim.InputCats)}.Normalized()
		}

		naiveClaim := e.setMergeClaim(naiveLevels, naiveCats)
		rep.LatestStatus = naiveClaim.Status
		if naiveClaim.Status == "ok" {
			rep.LatestOnly = Label{Level: naiveClaim.Least, Categories: e.categories.EntailmentClosure(naiveClaim.InputCats)}.Normalized()
		}

		if rep.Status == "ok" && naiveClaim.Status == "ok" {
			rep.OverwriteDetected, _ = overwriteLost(rep.Base, rep.LatestOnly, "ok", FragmentVersion{})
		} else if rep.Status != naiveClaim.Status {
			rep.OverwriteDetected = true
		}
		out[c.ID] = rep
	}
	return out, ids
}

// digestOfVersions is a stable encoding of a fragment's version list for use
// in a component digest. Content digests are what the archive supplies.
func digestOfVersions(vs []FragmentVersion) string {
	s := ""
	for _, v := range vs {
		s += v.Batch + "/" + v.Digest + "/" + LabelKey(v.Label) + ";"
	}
	return s
}

// delivery verifies one paragraph for one receiver.
func (e *Engine) delivery(p ParagraphInput, comps map[string]ComponentReport) DeliveryReport {
	rep := DeliveryReport{Paragraph: p.ID, Receiver: p.Receiver}
	var recv ReceiverInput
	found := false
	for _, r := range e.input.Receivers {
		if r.ID == p.Receiver {
			recv = r
			found = true
			break
		}
	}
	if !found {
		rep.Status = "unknown"
		rep.Reason = fmt.Sprintf("receiver %q is not declared", p.Receiver)
		rep.NaiveStatus = "unknown"
		return rep
	}
	rep.Domain = recv.Domain
	rep.Clearance = recv.Clearance.Normalized()

	statuses := make(map[string]int)
	naiveStatuses := make(map[string]int)
	var reasons []string

	for _, seg := range p.Segments {
		sr := SegmentReport{Component: seg.Component, Approval: seg.Approval, Digest: seg.Digest}
		comp, ok := comps[seg.Component]
		if !ok {
			sr.DeliveryStatus = KindInconsistent
			sr.DeliveryDetail = fmt.Sprintf("segment references undeclared component %q", seg.Component)
			sr.Base = Label{}
			sr.Effective = Label{}
			sr.NaiveStatus = KindInconsistent
			rep.Segments = append(rep.Segments, sr)
			statuses[KindInconsistent]++
			naiveStatuses[KindInconsistent]++
			reasons = append(reasons, sr.DeliveryDetail)
			continue
		}
		sr.Base = comp.Base
		sr.Effective = comp.Base
		sr.NaiveEffective = comp.LatestOnly
		sr.DowngradeStatus = "none"
		sr.DeliveryStatus = KindOK

		// Start from the component's own status. A component that cannot be
		// merged can never be delivered.
		if comp.Status != "ok" {
			sr.DeliveryStatus = comp.Status
			sr.DeliveryDetail = "component base label unresolved: " + comp.Detail
			if sr.DeliveryStatus == "" {
				sr.DeliveryStatus = KindInconsistent
			}
			sr.NaiveStatus = naiveDelivery(comp, recv, e)
			rep.Segments = append(rep.Segments, sr)
			statuses[sr.DeliveryStatus]++
			naiveStatuses[sr.NaiveStatus]++
			if sr.DeliveryDetail != "" {
				reasons = append(reasons, sr.DeliveryDetail)
			}
			continue
		}

		// Apply the content-scoped approval, if this segment names one.
		if seg.Approval != "" {
			ap, exists := e.approvalByID[seg.Approval]
			if !exists {
				sr.DowngradeStatus = ApprUnknownApproval
				sr.DowngradeDetail = fmt.Sprintf("approval %q is not declared", seg.Approval)
				sr.DeliveryStatus = KindUnauthorized
				sr.DeliveryDetail = sr.DowngradeDetail
				sr.NaiveStatus = naiveDelivery(comp, recv, e)
				rep.Segments = append(rep.Segments, sr)
				statuses[KindUnauthorized]++
				naiveStatuses[sr.NaiveStatus]++
				reasons = append(reasons, sr.DeliveryDetail)
				continue
			}
			fail := e.approvalApplies(ap, seg, comp, recv, comp.Base, e.asOf)
			if fail != "" {
				sr.DowngradeStatus = fail
				sr.DowngradeDetail = approvalFailureDetail(fail, ap, comp, recv)
				// An expired or non-downgrade approval is a distinct
				// authorization failure from a binding mismatch.
				switch fail {
				case ApprExpired, ApprNotDowngrade, ApprUnknownLabel:
					sr.DeliveryStatus = KindUnauthorized
				case ApprFromMismatch, ApprComponentMismatch, ApprDigestMismatch, ApprDomainMismatch:
					sr.DeliveryStatus = KindUnauthorized
				default:
					sr.DeliveryStatus = KindInconsistent
				}
				sr.DeliveryDetail = sr.DowngradeDetail
				sr.NaiveStatus = naiveDelivery(comp, recv, e)
				rep.Segments = append(rep.Segments, sr)
				statuses[sr.DeliveryStatus]++
				naiveStatuses[sr.NaiveStatus]++
				reasons = append(reasons, sr.DeliveryDetail)
				continue
			}
			// Approval binds and is a genuine downgrade: apply it.
			sr.Effective = ap.To.Normalized()
			sr.DowngradeStatus = ApprOK
		}

		// Check the (possibly downgraded) label against the receiver clearance.
		leq, why := labelLeq(e.levels, e.categories, sr.Effective, recv.Clearance)
		if !leq {
			sr.DeliveryStatus = KindUnauthorized
			sr.LevelPath = e.levels.Path(sr.Effective.Level, recv.Clearance.Level)
			paths, missing := categoryPathsFor(e.categories, recv.Clearance.Categories, sr.Effective.Categories)
			sr.CategoryPaths = paths
			sr.MissingCategories = missing
			sr.DeliveryDetail = fmt.Sprintf("effective label %s is not permitted for %s (domain %s): %s",
				LabelKey(sr.Effective), recv.ID, recv.Domain, why)
			if len(missing) > 0 {
				sr.DeliveryDetail += "; missing " + categoryList(missing)
			}
		} else {
			sr.DeliveryStatus = KindOK
			sr.LevelPath = e.levels.Path(sr.Effective.Level, recv.Clearance.Level)
			paths, _ := categoryPathsFor(e.categories, recv.Clearance.Categories, sr.Effective.Categories)
			sr.CategoryPaths = paths
		}

		sr.NaiveStatus = naiveDelivery(comp, recv, e)
		rep.Segments = append(rep.Segments, sr)
		statuses[sr.DeliveryStatus]++
		naiveStatuses[sr.NaiveStatus]++
		if sr.DeliveryStatus != KindOK && sr.DeliveryDetail != "" {
			reasons = append(reasons, sr.DeliveryDetail)
		}
	}

	rep.Status = resolveParagraphStatus(statuses)
	rep.NaiveStatus = resolveParagraphStatus(naiveStatuses)
	if rep.NaiveStatus == "" {
		rep.NaiveStatus = rep.Status
	}
	rep.Reason = joinStrings(reasons, " | ")
	rep.OverwriteMaskedViolation = rep.Status != KindOK && rep.NaiveStatus == KindOK
	return rep
}

// naiveDelivery evaluates the overwriting pipeline: join each component's
// latest version only, no version folding, no approval-expiry nuance.
func naiveDelivery(comp ComponentReport, recv ReceiverInput, e *Engine) string {
	if comp.LatestStatus != "ok" {
		if comp.LatestStatus == "" {
			return KindInconsistent
		}
		return comp.LatestStatus
	}
	leq, _ := labelLeq(e.levels, e.categories, comp.LatestOnly, recv.Clearance)
	if !leq {
		return KindUnauthorized
	}
	return KindOK
}

func approvalFailureDetail(fail string, ap ApprovalInput, comp ComponentReport, recv ReceiverInput) string {
	switch fail {
	case ApprExpired:
		return fmt.Sprintf("approval %s is expired at evaluation time (expires %s)", ap.ID, ap.ExpiresAt)
	case ApprNotDowngrade:
		return fmt.Sprintf("approval %s does not lower confidentiality: %s -> %s", ap.ID, LabelKey(ap.From), LabelKey(ap.To))
	case ApprUnknownLabel:
		return fmt.Sprintf("approval %s references an undeclared or cyclic label", ap.ID)
	case ApprComponentMismatch:
		return fmt.Sprintf("approval %s is bound to component %q, not %q", ap.ID, ap.Component, comp.ID)
	case ApprDigestMismatch:
		return fmt.Sprintf("approval %s is bound to content digest %q, which matches neither the segment nor any imported version of %q", ap.ID, ap.Digest, comp.ID)
	case ApprDomainMismatch:
		return fmt.Sprintf("approval %s is scoped to receiver domain %q, not %q", ap.ID, ap.ReceiverDomain, recv.Domain)
	case ApprFromMismatch:
		return fmt.Sprintf("approval %s was issued for source label %s, component now carries %s", ap.ID, LabelKey(ap.From), LabelKey(comp.Base))
	case ApprUnknownApproval:
		return "approval id is not declared"
	}
	return fail
}

// priority order for paragraph-level status: fatal consistency problems
// dominate, then ambiguity, then authorization failures.
func resolveParagraphStatus(counts map[string]int) string {
	if counts[KindInconsistent] > 0 {
		return KindInconsistent
	}
	// Undeclared evidence (an "unknown" segment) is a consistency failure: the
	// label cannot be tied to any declared concept, so it is not merely an
	// authorization denial.
	if counts["unknown"] > 0 {
		return KindInconsistent
	}
	if counts[KindCycle] > 0 {
		return KindCycle
	}
	if counts[KindIncompatible] > 0 {
		return KindIncompatible
	}
	if counts[KindAmbiguous] > 0 {
		return KindAmbiguous
	}
	if counts[KindUnauthorized] > 0 {
		return KindUnauthorized
	}
	if counts[KindOK] > 0 {
		return KindOK
	}
	return KindInconsistent
}

func categoryList(cs []Category) string {
	ss := make([]string, len(cs))
	for i, c := range cs {
		ss[i] = c.String()
	}
	sort.Strings(ss)
	return joinStrings(ss, ", ")
}

// Review runs the full review and returns a replayable report. Structural
// input problems are returned as an error; policy violations are recorded in
// the report.
func (e *Engine) Review() (*Report, error) {
	rep := &Report{AsOf: e.input.AsOf}
	rep.Levels = RelationTable{
		Nodes:  append([]string(nil), e.levels.levels...),
		Edges:  append([]Edge(nil), e.input.Levels.Edges...),
		Rows:   e.levels.tableBits(),
		Cycles: e.levels.CycleWitnesses(),
	}
	for i, n := range e.levels.levels {
		if e.levels.cyclic[i] {
			rep.Levels.Cyclic = append(rep.Levels.Cyclic, n)
		}
	}
	for _, d := range e.categories.Domains {
		rel := RelationTable{
			Nodes:  append([]string(nil), d.names...),
			Edges:  append([]Edge(nil), d.Edges...),
			Rows:   tableToBits(d.closure),
			Cycles: d.cycle,
		}
		for _, n := range d.names {
			if d.cyclic[n] {
				rel.Cyclic = append(rel.Cyclic, n)
			}
		}
		rep.Categories = append(rep.Categories, CategoryRelation{
			Domain:        d.Domain,
			RelationTable: rel,
		})
	}

	frag, fragOrder := e.fragmentReports()
	for _, id := range fragOrder {
		rep.Fragments = append(rep.Fragments, frag[id])
	}

	comps, compOrder := e.componentReports(frag)
	for _, id := range compOrder {
		rep.Components = append(rep.Components, comps[id])
	}

	for _, ap := range e.input.Approvals {
		rep.Approvals = append(rep.Approvals, e.VerifyApproval(ap.ID, e.asOf))
	}

	for _, p := range e.input.Paragraphs {
		rep.Deliveries = append(rep.Deliveries, e.delivery(p, comps))
	}

	rep.Summary = summarize(rep.Deliveries)
	signReport(rep)
	return rep, nil
}

func summarize(ds []DeliveryReport) Summary {
	statuses := make([]string, len(ds))
	for i, d := range ds {
		statuses[i] = d.Status
	}
	return summarizeStatuses(statuses)
}
