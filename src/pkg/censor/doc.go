// Package censor finds known secret values, and well-known credential formats,
// in the requests AI tools send to model providers, and replaces them with
// placeholders. It protects against accidental leaks.
//
// A value is indexed where it is decrypted (IndexValue) as keyed hashes of
// chunks of the value and of its common encodings; Entries never hold
// plaintext. A Key is a lookup key, one per tenant, and a confirming key, one
// per principal. Entries of another principal or of a guest are withheld:
// replaced by ph:<type> with no id, and only as a whole.
//
// Entries.Version names the scheme entries were made under. A change that makes
// new entries differ from what an older build writes for the same value and key
// needs a new scheme version, since a store may still hold the old ones.
//
// An indexed value becomes ph:<type>:<id>, and a match of a pattern rule
// (rules.yaml) ph:<label>:<n>. Scanning output again changes nothing. Reports
// hold counts, placeholders, labels and JSON pointers, never matched content.
// RewriteJSON rewrites strings in place and leaves every other byte. Text the
// provider signed or encrypted is reported and never changed.
package censor
