package kernel

import (
	"fmt"
	"sort"
	"time"
)

// labelLeq reports whether confidential label a is at most as restricted as
// b, i.e. a <= b in the product order. The level order must respect the
// hierarchy and every category of a must be entailed by a category of b.
func labelLeq(h *LevelHierarchy, ch *CategoryHierarchy, a, b Label) (bool, string) {
	if !h.Leq(a.Level, b.Level) {
		return false, fmt.Sprintf("level %q is not <= %q", a.Level, b.Level)
	}
	for _, c := range a.Categories {
		if !ch.Entails(b.Categories, c) {
			return false, fmt.Sprintf("category %s is not entailed by %s", c, LabelKey(b))
		}
	}
	return true, ""
}

// categoryPathsFor returns a declared-edge witness path for each category of
// want that must be covered from the available category set. A category that
// is present verbatim is witnessed by a self path.
func categoryPathsFor(ch *CategoryHierarchy, available, want []Category) ([]CategoryPathWitness, []Category) {
	var witnesses []CategoryPathWitness
	var missing []Category
	for _, w := range want {
		covered := false
		for _, av := range available {
			if av.Domain != w.Domain {
				continue
			}
			d := ch.Domain(w.Domain)
			if d == nil {
				continue
			}
			if av.Equal(w) {
				if p := d.Path(w.Name, w.Name); p != nil {
					witnesses = append(witnesses, CategoryPathWitness{Category: w.Name, Domain: w.Domain, Path: p})
				} else {
					witnesses = append(witnesses, CategoryPathWitness{Category: w.Name, Domain: w.Domain, Path: []string{w.Name}})
				}
				covered = true
				break
			}
			if ch.Entails([]Category{av}, w) {
				if p := d.Path(av.Name, w.Name); p != nil {
					witnesses = append(witnesses, CategoryPathWitness{Category: w.Name, Domain: w.Domain, Path: p})
					covered = true
					break
				}
			}
		}
		if !covered {
			missing = append(missing, w)
		}
	}
	sort.Slice(witnesses, func(i, j int) bool {
		if witnesses[i].Domain != witnesses[j].Domain {
			return witnesses[i].Domain < witnesses[j].Domain
		}
		return witnesses[i].Category < witnesses[j].Category
	})
	sortCategories(missing)
	return witnesses, missing
}

// intersectCategories returns the categories present in both a and b, where
// presence means entailed rather than spelled identically.
func intersectCategories(ch *CategoryHierarchy, a, b []Category) []Category {
	var out []Category
	for _, x := range a {
		if ch.Entails(b, x) || containsCategory(b, x) {
			out = append(out, x)
			continue
		}
		// If x dominates a category of b, keep the dominant concept.
		for _, y := range b {
			if x.Domain == y.Domain && ch.Entails([]Category{x}, y) {
				out = append(out, x)
				break
			}
		}
	}
	return normalizeCategories(out)
}

// VerifyApproval checks an approval's static validity (existence, expiry,
// downgrade direction) independent of any segment.
func (e *Engine) VerifyApproval(id string, asOf time.Time) ApprovalReport {
	ap, ok := e.approvalByID[id]
	if !ok {
		return ApprovalReport{ID: id, Status: ApprUnknownApproval, Detail: "approval id not declared"}
	}
	rep := ApprovalReport{
		ID:             ap.ID,
		Component:      ap.Component,
		Digest:         ap.Digest,
		ReceiverDomain: ap.ReceiverDomain,
		From:           ap.From,
		To:             ap.To,
		ExpiresAt:      ap.ExpiresAt,
	}
	if ap.ExpiresAt != "" && !asOf.IsZero() {
		exp, err := time.Parse(time.RFC3339, ap.ExpiresAt)
		if err != nil {
			rep.Status = ApprUnknownLabel
			rep.Detail = "approval expiry is not a valid RFC3339 timestamp: " + ap.ExpiresAt
			return rep
		}
		if asOf.After(exp) {
			rep.Status = ApprExpired
			rep.Detail = fmt.Sprintf("approval expired at %s, evaluated as of %s", ap.ExpiresAt, asOf.Format(time.RFC3339))
			return rep
		}
	}
	// An approval must be a genuine downgrade: To <= From.
	leq, why := labelLeq(e.levels, e.categories, ap.To, ap.From)
	if !leq {
		rep.Status = ApprNotDowngrade
		rep.Detail = "approval target is not below its source: " + why
		return rep
	}
	if !e.labelSafe(ap.From) || !e.labelSafe(ap.To) {
		rep.Status = ApprUnknownLabel
		rep.Detail = "approval references an undeclared or cyclic level/category"
		return rep
	}
	rep.Status = ApprOK
	return rep
}

// labelSafe reports whether every level and category of the label is declared
// and free of entailment cycles.
func (e *Engine) labelSafe(l Label) bool {
	if !e.levels.safeLabel(l) {
		return false
	}
	for _, c := range l.Categories {
		if !e.categories.Known(c) || e.categories.IsCyclic(c) {
			return false
		}
	}
	return true
}

// safeLabel reports whether all levels and categories in the label are
// declared and free of cycles.
func (h *LevelHierarchy) safeLabel(l Label) bool {
	if _, ok := h.idx[l.Level]; !ok {
		return false
	}
	if h.cyclic[h.idx[l.Level]] {
		return false
	}
	return true
}

// approvalApplies checks every binding of an approval against a concrete
// segment: component identity, digest, receiver domain, and from-label
// equality. It returns a failure kind or "" when everything binds.
func (e *Engine) approvalApplies(ap ApprovalInput, seg SegmentInput, comp ComponentReport, recv ReceiverInput, base Label, asOf time.Time) string {
	if ap.Component != seg.Component {
		return ApprComponentMismatch
	}
	if ap.ReceiverDomain != recv.Domain {
		return ApprDomainMismatch
	}
	if ap.Digest != "" && !digestBound(ap.Digest, seg.Digest, comp.Digests) {
		return ApprDigestMismatch
	}
	// The approval only covers the exact label it was issued against, up to
	// closure equivalence (two spellings that denote the same concept).
	if !labelEquivalent(e.levels, e.categories, base, ap.From) {
		return ApprFromMismatch
	}
	if ap.ExpiresAt != "" && !asOf.IsZero() {
		exp, err := time.Parse(time.RFC3339, ap.ExpiresAt)
		if err != nil || asOf.After(exp) {
			return ApprExpired
		}
	}
	if !e.labelSafe(ap.To) {
		return ApprUnknownLabel
	}
	return ""
}

// digestBound reports whether the approval's content digest names the
// delivered content. The segment may name a specific version digest; otherwise
// the approval binds if its digest matches any imported version of the
// component. An approval with no digest binds nothing (it is content-scoped,
// so a digest is mandatory) unless the segment also omits one.
func digestBound(approvalDigest, segmentDigest string, componentDigests []string) bool {
	if approvalDigest == "" {
		return segmentDigest == ""
	}
	if segmentDigest != "" {
		return approvalDigest == segmentDigest
	}
	for _, d := range componentDigests {
		if d == approvalDigest {
			return true
		}
	}
	return false
}

func categorySetEqual(ch *CategoryHierarchy, a, b []Category) bool {
	ca := ch.EntailmentClosure(a)
	cb := ch.EntailmentClosure(b)
	if len(ca) != len(cb) {
		return false
	}
	for i := range ca {
		if !ca[i].Equal(cb[i]) {
			return false
		}
	}
	return true
}

// labelEquivalent reports whether two labels denote the same point in the
// product order: the levels are mutually ordered and the category closures
// coincide.
func labelEquivalent(h *LevelHierarchy, ch *CategoryHierarchy, a, b Label) bool {
	if !h.Leq(a.Level, b.Level) || !h.Leq(b.Level, a.Level) {
		return false
	}
	return categorySetEqual(ch, a.Categories, b.Categories)
}
