// Package censor finds known secret values, and well-known credential formats,
// in the requests AI tools send to model providers, and replaces them with
// placeholders. It is leak protection against accidents and negligence, not
// against a process that sets out to get a value past it. The functions say
// how each part works; this is what holds across them, and what a change must
// not break.
//
// # What is indexed
//
// A value is indexed where it is decrypted (IndexValue). Each of its encoded
// forms (raw; base64 and base64url at all three alignments; hex in both cases;
// URL-encoded, %XX in either case; JSON-escaped; newlines as a literal \n; and
// each line that is one run of base64 or hex characters, as a PEM body's are)
// is cut into non-overlapping 12-byte chunks, or 24-byte ones where the scheme
// says (see Matching schemes). Per chunk the Entries keep part of a keyed
// rolling hash to look it up by, a keyed SHA-256 to confirm it, its index and
// the form's length. Entries carry no plaintext and nothing derived from the
// value but keyed hashes and lengths.
//
// A JSON value is indexed string by string, and text that is mostly names and
// values (a kubeconfig, an env or INI file) value by value; a URL's password,
// or the token that is its user, is indexed on its own too. Names, comments,
// headers and the text as a whole are not. Structure (PEM armour, a token's
// type prefix, a URL's scheme and host, a JWT's header and claims, chunks under
// 2.8 bits per byte, chunks of printable text with no digit and letters of one
// case, and all of an http or https URL with no credential, query, fragment or
// token in it) never makes a partial match alone. A value under 12 bytes
// or 2.5 bits per byte is not indexed and is listed as unprotected; so are a
// short JSON string or line, a URL with no credential, an email address and a
// certificate. A value that stands whole in one of IndexOptions.Public is
// refused (ErrPublic).
//
// # Keys, principals and tenants
//
// A Key is a lookup key, one per tenant, and a confirming key, one per
// principal (a login of the tenant). The daemon that scans holds every
// confirming key of its tenant and hands a client the lookup key and the
// confirming key of the login it states only when that is the daemon's own
// login. Nothing is shared between tenants: entries made under another lookup
// key than the index's are refused, except a guest's.
//
//   - Another login's entries, which its own daemon took and kept, are added
//     withheld (AddWithheld): replaced by ph:<type> with no id, and only where
//     a whole form stands. No finding written anywhere names the id, and
//     Finding.Withheld is never written out.
//   - A client that is not the daemon's own login is a guest. Its key shares
//     nothing with the index's, its entries are withheld, found by a pass of
//     their own, bounded apart (MaxGuestSecrets, MaxGuestChunks), never stored,
//     and belong to the daemon's process alone. Guests that state nothing share
//     one confirming key and are one guest. The guests' share never refuses a
//     guest: each registration is an entry of its own, and when the share is
//     full the oldest are dropped. Only a GuestBatch larger than the share by
//     itself is refused, with ErrIndexFull.
//   - Counts (IndexStats.Secrets) are per principal, so none says whether
//     another principal holds an id, and one principal's volume is bounded
//     apart from the whole (MaxKeySecrets, MaxKeyChunks).
//   - Entries a daemon reads back from its store are added with AddLoaded and
//     say so (Finding.Loaded) until a client adds them again (Registered).
//
// # Matching schemes
//
// Entries.Version is the scheme entries were made under; EntriesVersion is the
// one IndexValue writes. A scheme covers everything that decides whether one
// build matches another's entries: chunk sizes and which forms are cut at
// which; the hash construction (which key part keys what, the rolling hash's
// table, base and polynomial, truncation, what the tail hash covers); the set
// of forms, their names and how each is built and split; how weak chunks are
// marked and the length and entropy floors; and the wire layout of Entries. A
// change to any of these that makes new entries differ from what an older build
// writes for the same value and key is a new scheme version. What the scan does
// with a verified chunk is not part of a scheme and may change without one.
//
//   - 1: 12-byte chunks with the whole 64-bit rolling hash; the confirming hash
//     is keyed from the lookup key. Its entries are made under a key of the
//     running process alone and are never stored.
//   - 2: as 1, but a form of hex digits, and the base64 of a value of hex
//     digits, is cut into 24-byte chunks (Wide); the tail hash covers the last
//     whole chunk too; entries carry only the top 24 bits of a rolling hash
//     (Form.Lookups); and the confirming hash is keyed from the registering
//     principal's confirming key, without which nothing is indexed. It is the
//     scheme a store keeps.
//
// Every scheme in SupportedSchemes is matched side by side. Nothing converts
// entries and none replaces another: a type and id may name several values.
// Entries of a scheme the build does not match are refused by ParseEntries and
// Add, and a store keeps them for a build that does. Only schemes with no whole
// rolling hash may be stored (SchemeStorable).
//
// # What a placeholder looks like
//
// An indexed value becomes ph:<type>:<id>, or ph:<type> when its id is
// withheld; a rule match becomes ph:<label>:<n>, n the same for the same value
// for the life of the Index. Scanning output again changes nothing: no rule
// takes what begins at or inside a placeholder, and a keyword inside one is no
// keyword. RewriteBinary pads a shorter placeholder with '*' and cuts a longer
// one to the extent's length (an extent is at least 12 bytes for an indexed
// value and every shipped rule), and text that reads as such a placeholder of a
// type this index writes is never matched again.
//
// # What is never logged or stored
//
// Reports hold counts, placeholders, labels, form names and JSON pointers,
// never matched content. A withheld id appears in no output. Scheme 1 entries,
// a guest's entries and the keys of a process are never stored. The master the
// Phase AI proxy derives every key from stays with the daemon, a confirming key
// stays with its own principal's clients, and a daemon that keeps Entries keeps
// the master apart from them.
//
// # What is scanned
//
// RewriteJSON rewrites string values in place and leaves every other byte;
// JSON inside a string is walked and also matched as it stands. Redact does the
// same for plain bytes, Find reports ranges in bytes that cannot be rewritten,
// and RewriteBinary overwrites in place bytes whose length must not change.
// Base64 and hex runs of 24 characters or more are decoded and rescanned two
// levels deep, and gzip or zlib inside them is inflated (at most 1 MiB, and 256
// times its size); a match there replaces the whole run. Pattern rules
// (rules.yaml or ParseRules) then catch credential formats; a validator that
// passes raises a score and one that fails never lowers it. Overlapping matches
// are replaced as their union, so no part of a longer value stays behind.
//
// Text the provider signed or encrypted and the client sends back is reported
// and never changed, in exactly two places: a thinking block's strings in a
// message's content, and encrypted_content on an item of the input (see
// json.go). Nothing else is exempt, and RewriteBinary exempts nothing.
//
// RewriteBinary keeps the output exactly as long as the input, every byte
// outside a replaced extent as it was, every descended field's number, wire
// type and length as they were, and UTF-8 that was UTF-8. One call looks again
// at what it wrote until nothing changes, for at most eight looks.
//
// A scan stays linear in the body whatever has been indexed: a repeated chunk
// is indexed once, a lookup value leads to a bounded number of chunks per
// confirming key, a stretch already matched is not tried again, a withheld form
// is led to by one chunk, and protobuf is followed 100 deep.
//
// # Limits
//
//   - A fragment of an indexed value is caught only when it holds, whole, a
//     chunk that counts: certain from 23 bytes (twice the chunk, less one), at
//     some offsets from 12, never below. A base64 or hex form whose chunks carry
//     under 48 bits needs two whole chunks next to each other (certain from 35).
//     Under scheme 2 alone, as for a value a daemon knows only from its store,
//     a 24-byte-chunk form needs 47. The whole value is found in every case.
//   - A withheld value is matched whole or not at all, so a guess of part of
//     it is never answered. Of such a value a client can still learn, by timing
//     large requests, whether a guess of its leading chunk has the right 24
//     lookup bits, and whether a guess of its first four countable chunks is
//     right: the scan hashes those four whether or not any confirms.
//   - A value transformed any other way (reversed, split, re-encoded, encrypted,
//     compressed without base64 around it, in a base64 string of 16 KiB or more
//     other than as itself, or anywhere in one over 1 MiB), JSON object keys,
//     a number outside a string, a value split over two protobuf fields and
//     anything in a comment are not found.
//   - A client that holds its tenant's lookup key and Entries can test a guess
//     of a whole value against every lookup value it gives, without a
//     confirming key, so the 24 bits hide a chunk only while its guesses are
//     too many to list. A process that reads the keystore has every key, and
//     confirms a guessed chunk in about 2^(b-24) hashes for b unknown bits.
//   - Scheme 1's whole rolling hash, with the lookup key every client holds,
//     gives a 12-character chunk away in about 2^36 steps: that is why it is
//     never stored.
package censor
