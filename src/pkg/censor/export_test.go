package censor

// AddGuest adds one guest's entries as a registration of their own.
func (ix *Index) AddGuest(key *Key, e *Entries) error { return ix.NewGuestBatch().Add(key, e) }

// Found reports whether the scan found anything that is replaced: an indexed
// value or a pattern rule match that redacts.
func (r *Report) Found() bool { return r != nil && (r.Inventory > 0 || r.Redacted > 0) }

func base62(n uint32, width int) string {
	out := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		out[i] = base62Alphabet[n%62]
		n /= 62
	}
	return string(out)
}
