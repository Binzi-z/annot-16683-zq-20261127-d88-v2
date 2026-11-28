package kernel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// digestWriter accumulates a deterministic content digest. It never relies on
// map iteration order, so two runs over the same content produce the same
// value.
type digestWriter struct {
	parts []string
}

func newDigest() *digestWriter { return &digestWriter{} }

func (d *digestWriter) add(part string) { d.parts = append(d.parts, part) }

func (d *digestWriter) sum() string {
	h := sha256.New()
	for _, p := range d.parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// signReport computes and stores the report signature over the canonical JSON
// of every field except the signature and replay result.
func signReport(r *Report) {
	if r == nil {
		return
	}
	r.Signature = ""
	r.Verify = nil
	body, err := json.Marshal(r)
	if err != nil {
		return
	}
	sum := sha256.Sum256(body)
	r.Signature = "sha256:" + hex.EncodeToString(sum[:])
}

// ReportSignature recomputes the signature of a report body without mutating
// it.
func ReportSignature(r *Report) string {
	if r == nil {
		return ""
	}
	clone := *r
	clone.Signature = ""
	clone.Verify = nil
	body, err := json.Marshal(&clone)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}
