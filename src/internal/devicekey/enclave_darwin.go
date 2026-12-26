//go:build darwin

package devicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"syscall"
	"unsafe"
)

// The Secure Enclave is reached through the system's Security framework
// without cgo: the two libSystem functions that load a framework and find a
// symbol in it are imported the way golang.org/x/sys/unix imports libc, and
// everything else is called through the addresses they return.

//go:cgo_import_dynamic phase_devicekey_dlopen dlopen "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic phase_devicekey_dlsym dlsym "/usr/lib/libSystem.B.dylib"

// Set in enclave_darwin_*.s to the trampolines for dlopen and dlsym.
var (
	dlopenTrampolineAddr uintptr
	dlsymTrampolineAddr  uintptr
)

// Implemented in the runtime; golang.org/x/sys/unix reaches it the same way.
//
//go:linkname syscall_syscall6X syscall.syscall6X
func syscall_syscall6X(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

// SecureEnclave is the Mac's hardware key store.
func SecureEnclave() Hardware { return secureEnclave{} }

type secureEnclave struct{}

const (
	coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\x00"
	securityPath       = "/System/Library/Frameworks/Security.framework/Security\x00"
	// dlopen's RTLD_LAZY | RTLD_GLOBAL.
	dlopenMode = 0x1 | 0x8
	// CFNumber's kCFNumberSInt32Type and CFString's kCFStringEncodingUTF8.
	cfNumberSInt32   = 3
	cfStringEncoding = 0x08000100
)

// enclave is the loaded frameworks. Its mutex serialises every call: the
// memory handed to the frameworks is shared (see enclaveKeys).
var enclave struct {
	sync.Mutex
	loaded  bool
	loadErr error

	release, dictionaryCreate, dictionaryGetValue, numberCreate uintptr
	dataCreate, dataGetBytePtr, dataGetLength, stringCreate     uintptr
	keyCallBacks, valueCallBacks, booleanFalse                  uintptr

	keyCreateRandom, keyCreateWithData, keyCopyAttributes        uintptr
	keyCopyPublicKey, keyCopyExternal, keyCreateSignature        uintptr
	attrKeyType, attrKeyTypeEC, attrKeySize, attrKeyClass        uintptr
	attrKeyClassPrivate, attrTokenID, tokenSecureEnclave         uintptr
	privateKeyAttrs, attrIsPermanent, algorithmDigestECDSASHA256 uintptr
	// tokenObjectID is the attribute that holds a Secure Enclave key's
	// wrapped blob. The framework has no public constant for its name.
	tokenObjectID uintptr
}

// Memory handed to the frameworks lives in package variables, which the Go
// runtime never moves or frees. Each call copies what it needs before it
// returns, so the next call may reuse them.
var (
	enclaveKeys, enclaveValues [8]uintptr
	enclaveKeyBits             int32 = 256
	enclaveScratch             [4096]byte
)

func enclaveCall(fn uintptr, arguments ...uintptr) uintptr {
	var a [6]uintptr
	copy(a[:], arguments)
	result, _, _ := syscall_syscall6X(fn, a[0], a[1], a[2], a[3], a[4], a[5])
	return result
}

// cString is the address of a string literal that ends in a NUL byte.
func cString(literal string) uintptr { return uintptr(unsafe.Pointer(unsafe.StringData(literal))) }

// valueAt reads the pointer-sized value at an address the frameworks own.
func valueAt(address uintptr) uintptr { return **(**uintptr)(unsafe.Pointer(&address)) }

// enclaveLoad opens the frameworks and finds every symbol once. Called with
// the mutex held.
func enclaveLoad() error {
	if enclave.loaded {
		return enclave.loadErr
	}
	enclave.loaded = true
	var missing bool
	open := func(path string) uintptr {
		handle := enclaveCall(dlopenTrampolineAddr, cString(path), dlopenMode)
		missing = missing || handle == 0
		return handle
	}
	function := func(library uintptr, name string) uintptr {
		if library == 0 {
			return 0
		}
		address := enclaveCall(dlsymTrampolineAddr, library, cString(name))
		missing = missing || address == 0
		return address
	}
	// constant reads a global of the framework that holds a pointer.
	constant := func(library uintptr, name string) uintptr {
		address := function(library, name)
		if address == 0 {
			return 0
		}
		value := valueAt(address)
		missing = missing || value == 0
		return value
	}
	cf, sec := open(coreFoundationPath), open(securityPath)
	e := &enclave
	e.release = function(cf, "CFRelease\x00")
	e.dictionaryCreate = function(cf, "CFDictionaryCreate\x00")
	e.dictionaryGetValue = function(cf, "CFDictionaryGetValue\x00")
	e.numberCreate = function(cf, "CFNumberCreate\x00")
	e.dataCreate = function(cf, "CFDataCreate\x00")
	e.dataGetBytePtr = function(cf, "CFDataGetBytePtr\x00")
	e.dataGetLength = function(cf, "CFDataGetLength\x00")
	e.stringCreate = function(cf, "CFStringCreateWithCString\x00")
	e.keyCallBacks = function(cf, "kCFTypeDictionaryKeyCallBacks\x00")
	e.valueCallBacks = function(cf, "kCFTypeDictionaryValueCallBacks\x00")
	e.booleanFalse = constant(cf, "kCFBooleanFalse\x00")
	e.keyCreateRandom = function(sec, "SecKeyCreateRandomKey\x00")
	e.keyCreateWithData = function(sec, "SecKeyCreateWithData\x00")
	e.keyCopyAttributes = function(sec, "SecKeyCopyAttributes\x00")
	e.keyCopyPublicKey = function(sec, "SecKeyCopyPublicKey\x00")
	e.keyCopyExternal = function(sec, "SecKeyCopyExternalRepresentation\x00")
	e.keyCreateSignature = function(sec, "SecKeyCreateSignature\x00")
	e.attrKeyType = constant(sec, "kSecAttrKeyType\x00")
	e.attrKeyTypeEC = constant(sec, "kSecAttrKeyTypeECSECPrimeRandom\x00")
	e.attrKeySize = constant(sec, "kSecAttrKeySizeInBits\x00")
	e.attrKeyClass = constant(sec, "kSecAttrKeyClass\x00")
	e.attrKeyClassPrivate = constant(sec, "kSecAttrKeyClassPrivate\x00")
	e.attrTokenID = constant(sec, "kSecAttrTokenID\x00")
	e.tokenSecureEnclave = constant(sec, "kSecAttrTokenIDSecureEnclave\x00")
	e.privateKeyAttrs = constant(sec, "kSecPrivateKeyAttrs\x00")
	e.attrIsPermanent = constant(sec, "kSecAttrIsPermanent\x00")
	e.algorithmDigestECDSASHA256 = constant(sec, "kSecKeyAlgorithmECDSASignatureDigestX962SHA256\x00")
	if !missing {
		e.tokenObjectID = enclaveCall(e.stringCreate, 0, cString("toid\x00"), cfStringEncoding)
		missing = e.tokenObjectID == 0
	}
	if missing {
		enclave.loadErr = errors.New("the Security framework could not be loaded")
	}
	return enclave.loadErr
}

// enclaveRelease gives back what a Create or Copy call returned.
func enclaveRelease(references ...uintptr) {
	for _, reference := range references {
		if reference != 0 {
			enclaveCall(enclave.release, reference)
		}
	}
}

// enclaveDictionary makes a dictionary from key, value pairs.
func enclaveDictionary(pairs ...uintptr) uintptr {
	count := len(pairs) / 2
	for index := 0; index < count; index++ {
		enclaveKeys[index], enclaveValues[index] = pairs[2*index], pairs[2*index+1]
	}
	return enclaveCall(enclave.dictionaryCreate, 0,
		uintptr(unsafe.Pointer(&enclaveKeys)), uintptr(unsafe.Pointer(&enclaveValues)),
		uintptr(count), enclave.keyCallBacks, enclave.valueCallBacks)
}

// enclaveData copies bytes into a new CFData. It takes at most the scratch
// buffer's size; callers check.
func enclaveData(bytes []byte) uintptr {
	copy(enclaveScratch[:], bytes)
	return enclaveCall(enclave.dataCreate, 0, uintptr(unsafe.Pointer(&enclaveScratch)), uintptr(len(bytes)))
}

// enclaveBytes copies a CFData's bytes out of the framework's memory.
func enclaveBytes(data uintptr) []byte {
	if data == 0 {
		return nil
	}
	length := int(enclaveCall(enclave.dataGetLength, data))
	pointer := enclaveCall(enclave.dataGetBytePtr, data)
	if length <= 0 || length > 1<<20 || pointer == 0 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice(*(**byte)(unsafe.Pointer(&pointer)), length)...)
}

// enclavePublicKey reads the public half of a key reference.
func enclavePublicKey(key uintptr) (*ecdsa.PublicKey, error) {
	public := enclaveCall(enclave.keyCopyPublicKey, key)
	if public == 0 {
		return nil, errors.New("the Secure Enclave key has no public half")
	}
	external := enclaveCall(enclave.keyCopyExternal, public, 0)
	point := enclaveBytes(external)
	enclaveRelease(external, public)
	parsed, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, errors.New("the Secure Enclave key's public half is not a P-256 point")
	}
	return parsed, nil
}

// Create makes a P-256 key in the Secure Enclave. The key is not made
// permanent, so no keychain item is created: what lasts is the wrapped blob
// this returns, which only this Mac's Secure Enclave can turn back into the
// key.
func (secureEnclave) Create() (crypto.Signer, []byte, error) {
	enclave.Lock()
	defer enclave.Unlock()
	if err := enclaveLoad(); err != nil {
		return nil, nil, err
	}
	e := &enclave
	private := enclaveDictionary(e.attrIsPermanent, e.booleanFalse)
	size := enclaveCall(e.numberCreate, 0, cfNumberSInt32, uintptr(unsafe.Pointer(&enclaveKeyBits)))
	attributes := enclaveDictionary(
		e.attrKeyType, e.attrKeyTypeEC,
		e.attrKeySize, size,
		e.attrTokenID, e.tokenSecureEnclave,
		e.privateKeyAttrs, private,
	)
	var key uintptr
	if private != 0 && size != 0 && attributes != 0 {
		key = enclaveCall(e.keyCreateRandom, attributes, 0)
	}
	enclaveRelease(attributes, size, private)
	if key == 0 {
		return nil, nil, errors.New("the Secure Enclave made no key")
	}
	copied := enclaveCall(e.keyCopyAttributes, key)
	var blob []byte
	if copied != 0 {
		// The dictionary owns the value; it is copied out before the release.
		blob = enclaveBytes(enclaveCall(e.dictionaryGetValue, copied, e.tokenObjectID))
		enclaveRelease(copied)
	}
	if len(blob) == 0 || len(blob) > len(enclaveScratch) {
		enclaveRelease(key)
		return nil, nil, errors.New("the Secure Enclave key has no blob to keep")
	}
	public, err := enclavePublicKey(key)
	if err != nil {
		enclaveRelease(key)
		return nil, nil, err
	}
	return &enclaveKey{reference: key, public: public}, blob, nil
}

// Restore turns a wrapped blob from Create back into the key. It fails on
// any other Mac, and on this one after its Secure Enclave was reset.
func (secureEnclave) Restore(blob []byte) (crypto.Signer, error) {
	if len(blob) == 0 || len(blob) > len(enclaveScratch) {
		return nil, errors.New("the stored Secure Enclave key cannot be read")
	}
	enclave.Lock()
	defer enclave.Unlock()
	if err := enclaveLoad(); err != nil {
		return nil, err
	}
	e := &enclave
	wrapped := enclaveData(blob)
	empty := enclaveData(nil)
	attributes := enclaveDictionary(
		e.attrKeyType, e.attrKeyTypeEC,
		e.attrKeyClass, e.attrKeyClassPrivate,
		e.attrTokenID, e.tokenSecureEnclave,
		e.tokenObjectID, wrapped,
	)
	var key uintptr
	if wrapped != 0 && empty != 0 && attributes != 0 {
		key = enclaveCall(e.keyCreateWithData, empty, attributes, 0)
	}
	enclaveRelease(attributes, empty, wrapped)
	if key == 0 {
		return nil, errors.New("this Mac's Secure Enclave did not accept the stored key")
	}
	public, err := enclavePublicKey(key)
	if err != nil {
		enclaveRelease(key)
		return nil, err
	}
	return &enclaveKey{reference: key, public: public}, nil
}

// enclaveKey is a key in the Secure Enclave. The reference is kept for the
// life of the process.
type enclaveKey struct {
	reference uintptr
	public    *ecdsa.PublicKey
}

func (k *enclaveKey) Public() crypto.PublicKey { return k.public }

// Sign signs a SHA-256 digest and returns the signature as ASN.1 DER, as the
// standard library's ECDSA keys do.
func (k *enclaveKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(digest) != sha256.Size || (opts != nil && opts.HashFunc() != crypto.SHA256) {
		return nil, errors.New("a Secure Enclave device key signs SHA-256 digests only")
	}
	enclave.Lock()
	defer enclave.Unlock()
	if err := enclaveLoad(); err != nil {
		return nil, err
	}
	message := enclaveData(digest)
	if message == 0 {
		return nil, errors.New("the Secure Enclave could not be given the digest")
	}
	signature := enclaveCall(enclave.keyCreateSignature, k.reference, enclave.algorithmDigestECDSASHA256, message, 0)
	signed := enclaveBytes(signature)
	enclaveRelease(signature, message)
	if len(signed) == 0 {
		return nil, errors.New("the Secure Enclave did not sign")
	}
	return signed, nil
}
