//go:build !darwin

package devicekey

// SecureEnclave is the Mac's hardware key store. Other systems have none
// that Phase uses, so a device key there is a software key.
func SecureEnclave() Hardware { return nil }
