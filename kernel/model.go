package kernel

// Input is the complete, self-contained description of one archive packet
// review. Everything needed to reach and replay a verdict is present here.
type Input struct {
	// AsOf is the RFC3339 instant used to evaluate approval expiry. When it is
	// empty no expiry is enforced.
	AsOf string `json:"asOf"`

	Levels          LevelHierarchyInput   `json:"levels"`
	CategoryDomains []CategoryDomainInput `json:"categoryDomains"`

	Fragments  []FragmentInput  `json:"fragments"`
	Batches    []BatchInput     `json:"batches"`
	Components []ComponentInput `json:"components"`
	Approvals  []ApprovalInput  `json:"approvals"`
	Receivers  []ReceiverInput  `json:"receivers"`
	Paragraphs []ParagraphInput `json:"paragraphs"`
}

// LevelHierarchyInput declares the abstract confidentiality partial order.
type LevelHierarchyInput struct {
	Nodes []string `json:"nodes"`
	Edges []Edge   `json:"edges"`
}

// CategoryDomainInput declares the entailment relation for one domain.
type CategoryDomainInput struct {
	Domain string   `json:"domain"`
	Nodes  []string `json:"nodes"`
	Edges  []Edge   `json:"edges"`
}

// FragmentInput declares a synthetic fragment and the digest the archive
// claims for it.
type FragmentInput struct {
	ID            string `json:"id"`
	ContentDigest string `json:"contentDigest"`
}

// BatchInput is one import batch. Batches are applied in the given order.
type BatchInput struct {
	ID      string        `json:"id"`
	Imports []ImportInput `json:"imports"`
}

// ImportInput is a single fragment version carried by a batch.
type ImportInput struct {
	Fragment string `json:"fragment"`
	Label    Label  `json:"label"`
	Digest   string `json:"digest"`
}

// ComponentInput groups fragments that are stitched into one paragraph
// constituent.
type ComponentInput struct {
	ID        string   `json:"id"`
	Fragments []string `json:"fragments"`
}

// ApprovalInput is a content-scoped downgrade approval.
type ApprovalInput struct {
	ID             string `json:"id"`
	Component      string `json:"component"`
	Digest         string `json:"digest"`
	ReceiverDomain string `json:"receiverDomain"`
	From           Label  `json:"from"`
	To             Label  `json:"to"`
	ExpiresAt      string `json:"expiresAt"`
}

// ReceiverInput is a downstream consumer with a domain-scoped clearance.
type ReceiverInput struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`
	Clearance Label  `json:"clearance"`
}

// ParagraphInput is a mixed paragraph delivered to one receiver.
type ParagraphInput struct {
	ID       string         `json:"id"`
	Receiver string         `json:"receiver"`
	Segments []SegmentInput `json:"segments"`
}

// SegmentInput is one constituent of a mixed paragraph.
type SegmentInput struct {
	Component string `json:"component"`
	Approval  string `json:"approval,omitempty"`
	Digest    string `json:"digest,omitempty"`
}

// Explanation kind constants. Cycle, unauthorized and inconsistent are the
// three failure explanations the brief requires to stay distinct.
const (
	KindOK           = "ok"
	KindAmbiguous    = "ambiguous"
	KindIncompatible = "incompatible"
	KindCycle        = "cycle"
	KindUnauthorized = "unauthorized"
	KindInconsistent = "inconsistent"
)

// Approval failure kinds.
const (
	ApprOK                = "ok"
	ApprExpired           = "expired"
	ApprNotDowngrade      = "not-a-downgrade"
	ApprUnknownLabel      = "unknown-label"
	ApprComponentMismatch = "component-mismatch"
	ApprDigestMismatch    = "digest-mismatch"
	ApprDomainMismatch    = "domain-mismatch"
	ApprFromMismatch      = "from-mismatch"
	ApprUnknownApproval   = "unknown-approval"
)

// Report is the replayable verdict. It carries the relation tables, the small
// witnesses, and every decision so an independent verifier can re-derive the
// outcome without the original hierarchy.
type Report struct {
	AsOf       string             `json:"asOf"`
	Levels     RelationTable      `json:"levels"`
	Categories []CategoryRelation `json:"categories"`

	Fragments  []FragmentReport  `json:"fragments"`
	Components []ComponentReport `json:"components"`
	Approvals  []ApprovalReport  `json:"approvals"`
	Deliveries []DeliveryReport  `json:"deliveries"`

	Summary Summary `json:"summary"`

	// Signature is a content digest over the canonical report body (excluding
	// the signature and the replay result). Any replayed mismatch is a problem.
	Signature string `json:"signature"`
	// Verify is the result of replaying this report from its relation tables
	// and witnesses only. It is nil until Replay is called.
	Verify *VerifyResult `json:"verify,omitempty"`
}

// RelationTable is a reflexive-transitive closure encoded as one '0'/'1' row
// per node, in Nodes order. Edges are the declared generating edges.
type RelationTable struct {
	Nodes  []string   `json:"nodes"`
	Edges  []Edge     `json:"edges"`
	Rows   []string   `json:"rows"`
	Cycles [][]string `json:"cycles,omitempty"`
	Cyclic []string   `json:"cyclic,omitempty"`
}

// CategoryRelation is the relation table for one category domain.
type CategoryRelation struct {
	Domain string `json:"domain"`
	RelationTable
}

// FragmentReport records how fragment versions accumulated across batches.
type FragmentReport struct {
	ID       string            `json:"id"`
	Versions []FragmentVersion `json:"versions"`
	Merged   Label             `json:"merged"`
	Status   string            `json:"status"`
	Detail   string            `json:"detail,omitempty"`
	// LatestOnly is the label a naive "latest wins" reader would keep.
	LatestOnly Label `json:"latestOnly"`
	// OverwriteDetected is true when latest-wins loses information relative to
	// the correct join of all versions.
	OverwriteDetected bool           `json:"overwriteDetected"`
	OverwriteDetail   string         `json:"overwriteDetail,omitempty"`
	Merge             *SetMergeClaim `json:"merge,omitempty"`
}

// FragmentVersion is one imported version of a fragment.
type FragmentVersion struct {
	Batch  string `json:"batch"`
	Label  Label  `json:"label"`
	Digest string `json:"digest"`
}

// SetMergeClaim is the replayable join of a set of levels plus the category
// union. Witnesses prove every minimal bound is an upper bound of every input.
type SetMergeClaim struct {
	InputLevels []string     `json:"inputLevels"`
	InputCats   []Category   `json:"inputCategories"`
	Status      string       `json:"status"`
	Least       string       `json:"least,omitempty"`
	Minimal     []string     `json:"minimal"`
	Upper       []string     `json:"upperBounds"`
	Excluded    []Exclusion  `json:"excluded"`
	Witnesses   []SetWitness `json:"witnesses"`
	Reason      string       `json:"reason,omitempty"`
}

// SetWitness proves one minimal bound bounds every input level.
type SetWitness struct {
	Bound string              `json:"bound"`
	From  map[string][]string `json:"from"`
}

// ComponentReport records the merged label of a stitched component.
type ComponentReport struct {
	ID        string   `json:"id"`
	Fragments []string `json:"fragments"`
	Digest    string   `json:"digest"`
	// Digests holds every imported version digest of the component's
	// fragments. An approval's content digest must be one of these to bind.
	Digests []string `json:"digests"`
	Base    Label    `json:"base"`
	Status  string   `json:"status"`
	Detail  string   `json:"detail,omitempty"`
	// LatestOnly is the label the overwriting pipeline would have produced by
	// joining each fragment's latest version only.
	LatestOnly        Label          `json:"latestOnly"`
	LatestStatus      string         `json:"latestStatus"`
	OverwriteDetected bool           `json:"overwriteDetected"`
	Merge             *SetMergeClaim `json:"merge,omitempty"`
}

// ApprovalReport records an approval's static validity plus the binding checks
// it was asked to satisfy.
type ApprovalReport struct {
	ID             string `json:"id"`
	Component      string `json:"component"`
	Digest         string `json:"digest"`
	ReceiverDomain string `json:"receiverDomain"`
	From           Label  `json:"from"`
	To             Label  `json:"to"`
	ExpiresAt      string `json:"expiresAt"`
	Status         string `json:"status"`
	Detail         string `json:"detail,omitempty"`
}

// DeliveryReport is the per-paragraph delivery verdict.
type DeliveryReport struct {
	Paragraph string `json:"paragraph"`
	Receiver  string `json:"receiver"`
	Domain    string `json:"domain"`
	// Clearance is the receiver's clearance label, included as replay evidence.
	Clearance Label           `json:"clearance"`
	Status    string          `json:"status"`
	Reason    string          `json:"reason,omitempty"`
	Segments  []SegmentReport `json:"segments"`
	// NaiveStatus is what the overwriting (latest-wins) pipeline would have
	// reported for the same paragraph.
	NaiveStatus string `json:"naiveStatus"`
	// OverwriteMaskedViolation is true when the correct pipeline rejects the
	// paragraph but the overwriting pipeline would have accepted it.
	OverwriteMaskedViolation bool `json:"overwriteMaskedViolation"`
}

// SegmentReport is the verdict for one paragraph constituent.
type SegmentReport struct {
	Component         string                `json:"component"`
	Approval          string                `json:"approval,omitempty"`
	Digest            string                `json:"digest,omitempty"`
	Base              Label                 `json:"base"`
	Effective         Label                 `json:"effective"`
	DowngradeStatus   string                `json:"downgradeStatus"`
	DowngradeDetail   string                `json:"downgradeDetail,omitempty"`
	DeliveryStatus    string                `json:"status"`
	DeliveryDetail    string                `json:"detail,omitempty"`
	LevelPath         []string              `json:"levelPath,omitempty"`
	CategoryPaths     []CategoryPathWitness `json:"categoryPaths,omitempty"`
	MissingCategories []Category            `json:"missingCategories,omitempty"`
	NaiveEffective    Label                 `json:"naiveEffective"`
	NaiveStatus       string                `json:"naiveStatus"`
}

// CategoryPathWitness proves a category is entailed along declared domain
// edges.
type CategoryPathWitness struct {
	Category string   `json:"category"`
	Domain   string   `json:"domain"`
	Path     []string `json:"path"`
}

// Summary aggregates the review at a glance.
type Summary struct {
	Total        int `json:"total"`
	OK           int `json:"ok"`
	Failing      int `json:"failing"`
	Cycles       int `json:"cycles"`
	Unauthorized int `json:"unauthorized"`
	Inconsistent int `json:"inconsistent"`
	Ambiguous    int `json:"ambiguous"`
	Incompatible int `json:"incompatible"`
}

// VerifyResult is the output of an independent replay.
type VerifyResult struct {
	OK       bool     `json:"ok"`
	Problems []string `json:"problems,omitempty"`
}
