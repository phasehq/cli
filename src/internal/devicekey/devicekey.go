// Package devicekey holds this machine user's device key: a long-lived P-256
// key that signs every request the CLI sends with a Phase token, so the
// Console can accept a token that is pinned to this device only from here.
//
// On a Mac the key is made in the Secure Enclave and only the wrapped blob
// that restores it on this Mac is kept. Everywhere else, and on a Mac where
// that fails, it is a software key. The key is kept in the system keystore
// under its own name, or in device-key.json in the Phase config directory
// when there is no keystore or plain storage was chosen. That file is always
// written: when the key is in the keystore it holds only the public half and
// says where the rest is, so a machine with no device key never has its
// keystore asked.
package devicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	gokeyring "github.com/zalando/go-keyring"
)

const (
	// KindSecureEnclave and KindSoftware are the two kinds of device key, as
	// the Console names them.
	KindSecureEnclave = "secure_enclave"
	KindSoftware      = "software"

	// FileName is the device key's file in the Phase config directory.
	FileName = "device-key.json"

	keyringService = "phase-cli-device-key"
	keyringUser    = "private-key-v1"

	recordVersion  = 1
	storageKeyring = "keyring"
	storageFile    = "file"
	// maxFileBytes bounds what is read from device-key.json.
	maxFileBytes = 64 << 10
)

var (
	// ErrNotFound means this machine user has no device key.
	ErrNotFound = errors.New("this machine has no device key")
	// ErrKeystoreUnreachable means the system keystore did not answer, so a
	// device key it holds was not removed.
	ErrKeystoreUnreachable = errors.New("the system keystore could not be reached")
)

// Keyring is the part of a system keystore the device key needs.
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, value string) error
	Delete(service, user string) error
}

// OSKeyring is the system keystore.
type OSKeyring struct{}

func (OSKeyring) Get(service, user string) (string, error) { return gokeyring.Get(service, user) }
func (OSKeyring) Set(service, user, value string) error    { return gokeyring.Set(service, user, value) }
func (OSKeyring) Delete(service, user string) error        { return gokeyring.Delete(service, user) }

// Hardware makes and restores keys that never leave this machine's hardware.
type Hardware interface {
	// Create makes a new P-256 key and returns it with the wrapped blob that
	// restores it on this machine and nowhere else.
	Create() (crypto.Signer, []byte, error)
	// Restore gives back the key a blob from Create stands for.
	Restore(blob []byte) (crypto.Signer, error)
}

// Store is where a device key is kept. The zero value keeps a software key
// in a file and touches neither a keystore nor any hardware, so nothing
// reaches the system's own by accident.
type Store struct {
	// Directory is the Phase config directory, where device-key.json lives.
	Directory string
	// Keyring is the system keystore, or nil when there is none to use.
	Keyring Keyring
	// Hardware makes hardware keys, or is nil for software keys only.
	Hardware Hardware
}

// Key is a device key. It signs like any crypto.Signer; a hardware key
// returns ASN.1 DER signatures, as the standard library does.
type Key struct {
	signer crypto.Signer
	public *ecdsa.PublicKey
	point  []byte
	kind   string
}

func (k *Key) Public() crypto.PublicKey { return k.public }

func (k *Key) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.signer.Sign(random, digest, opts)
}

// Kind is KindSecureEnclave or KindSoftware.
func (k *Key) Kind() string { return k.kind }

// PublicKeyHex is the public key as the Console reads it: the uncompressed
// point, 65 bytes, in lowercase hex.
func (k *Key) PublicKeyHex() string { return hex.EncodeToString(k.point) }

// Fingerprint is a short name for the key to show a person: the first 16
// hex characters of the SHA-256 of the public key.
func (k *Key) Fingerprint() string {
	digest := sha256.Sum256(k.point)
	return hex.EncodeToString(digest[:])[:16]
}

func (k *Key) String() string   { return "devicekey.Key{" + k.kind + " " + k.Fingerprint() + "}" }
func (k *Key) GoString() string { return k.String() }

// fileRecord is device-key.json. Secret is there only when Storage is "file".
type fileRecord struct {
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	PublicKey string `json:"publicKey"`
	Storage   string `json:"storage"`
	Secret    string `json:"secret,omitempty"`
}

// keyringRecord is the keystore entry.
type keyringRecord struct {
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	PublicKey string `json:"publicKey"`
	Secret    string `json:"secret"`
}

func (s Store) path() (string, error) {
	if s.Directory == "" {
		return "", errors.New("the device key has no directory to be kept in")
	}
	return filepath.Join(s.Directory, FileName), nil
}

// Exists reports whether this machine user has a device key on record,
// without reading the key or asking a keystore.
func (s Store) Exists() bool {
	path, err := s.path()
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func (s Store) readFile() (fileRecord, error) {
	path, err := s.path()
	if err != nil {
		return fileRecord{}, err
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return fileRecord{}, ErrNotFound
	}
	if err != nil {
		return fileRecord{}, fmt.Errorf("read the device key file: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return fileRecord{}, fmt.Errorf("read the device key file: %w", err)
	}
	var record fileRecord
	if len(data) > maxFileBytes || json.Unmarshal(data, &record) != nil {
		return fileRecord{}, errors.New("the device key file cannot be read")
	}
	if record.Version != recordVersion {
		return fileRecord{}, errors.New("the device key file is from another version of Phase")
	}
	return record, nil
}

// Load returns this machine user's device key. ErrNotFound means there is
// none; any other error means one is on record and cannot be used here.
// ErrKeystoreUnreachable among them means only for now: the key is kept in
// a keystore that did not answer.
func (s Store) Load() (*Key, error) {
	record, err := s.readFile()
	if err != nil {
		return nil, err
	}
	secret := record.Secret
	switch record.Storage {
	case storageFile:
	case storageKeyring:
		if s.Keyring == nil {
			return nil, fmt.Errorf("the device key is in the system keystore, which is not available: %w", ErrKeystoreUnreachable)
		}
		value, err := s.Keyring.Get(keyringService, keyringUser)
		if errors.Is(err, gokeyring.ErrNotFound) {
			return nil, errors.New("the device key is no longer in the system keystore")
		}
		if err != nil {
			// The key may well still be there: a locked keychain, or a
			// session with no keystore to speak to.
			return nil, fmt.Errorf("read the device key from the system keystore: %w (%w)", err, ErrKeystoreUnreachable)
		}
		var stored keyringRecord
		if json.Unmarshal([]byte(value), &stored) != nil || stored.Version != recordVersion {
			return nil, errors.New("the device key in the system keystore cannot be read")
		}
		if stored.Kind != record.Kind || stored.PublicKey != record.PublicKey {
			return nil, errors.New("the device key in the system keystore is not the one on record")
		}
		secret = stored.Secret
	default:
		return nil, errors.New("the device key file cannot be read")
	}
	material, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(material) == 0 {
		return nil, errors.New("the device key cannot be read")
	}
	signer, err := s.restore(record.Kind, material)
	if err != nil {
		return nil, err
	}
	key, err := newKey(signer, record.Kind)
	if err != nil {
		return nil, err
	}
	if key.PublicKeyHex() != record.PublicKey {
		return nil, errors.New("the device key is not the one on record")
	}
	return key, nil
}

func (s Store) restore(kind string, material []byte) (crypto.Signer, error) {
	switch kind {
	case KindSoftware:
		parsed, err := x509.ParsePKCS8PrivateKey(material)
		if err != nil {
			return nil, errors.New("the device key cannot be read")
		}
		private, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || private.Curve != elliptic.P256() {
			return nil, errors.New("the device key is not a P-256 key")
		}
		return private, nil
	case KindSecureEnclave:
		if s.Hardware == nil {
			return nil, errors.New("the device key is a Secure Enclave key, which this system cannot use")
		}
		signer, err := s.Hardware.Restore(material)
		if err != nil {
			return nil, fmt.Errorf("restore the device key from the Secure Enclave: %w", err)
		}
		return signer, nil
	default:
		return nil, errors.New("the device key is of a kind this version of Phase does not know")
	}
}

// LoadOrCreate returns this machine user's device key, making one when there
// is none or the one on record can never be used here. created says a new
// key was made. With insecureStorage, or when the keystore will not take it,
// a new key is kept in device-key.json.
//
// A key kept in a keystore that does not answer just now is not replaced:
// that is ErrKeystoreUnreachable. Replacing it would end every token pinned
// to it, and leave the new key in a file because the keystore took nothing.
func (s Store) LoadOrCreate(insecureStorage bool) (key *Key, created bool, err error) {
	key, err = s.Load()
	if err == nil {
		return key, false, nil
	}
	if errors.Is(err, ErrKeystoreUnreachable) {
		return nil, false, err
	}
	path, err := s.path()
	if err != nil {
		return nil, false, err
	}
	// Two logins at once must not each make a key: the file could end up
	// naming one and the keystore holding the other. The second waits here,
	// then finds the key the first made. Where no lock can be had, the
	// directory cannot be written and making a key fails below anyway.
	if os.MkdirAll(s.Directory, 0o700) == nil {
		if unlock, err := lockFile(path + ".lock"); err == nil {
			defer unlock()
			key, err := s.Load()
			if err == nil {
				return key, false, nil
			}
			if errors.Is(err, ErrKeystoreUnreachable) {
				return nil, false, err
			}
		}
	}
	if s.Hardware != nil {
		if key, err := s.createWith(s.newHardwareKey, insecureStorage); err == nil {
			return key, true, nil
		}
		// The hardware made no usable key, or one that could not be read
		// back: a software key takes its place.
	}
	key, err = s.createWith(newSoftwareKey, insecureStorage)
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// createWith makes a key, stores it, and returns it as a later command will
// load it: a key that cannot be read back is not one to pin a token to.
func (s Store) createWith(create func() (*Key, []byte, error), insecureStorage bool) (*Key, error) {
	key, material, err := create()
	if err != nil {
		return nil, err
	}
	if err := selfTest(key); err != nil {
		return nil, err
	}
	if err := s.save(key, material, insecureStorage); err != nil {
		return nil, err
	}
	loaded, err := s.Load()
	if err != nil {
		return nil, err
	}
	if err := selfTest(loaded); err != nil {
		return nil, err
	}
	return loaded, nil
}

func (s Store) newHardwareKey() (*Key, []byte, error) {
	signer, blob, err := s.Hardware.Create()
	if err != nil {
		return nil, nil, err
	}
	if len(blob) == 0 {
		return nil, nil, errors.New("the hardware returned no key to keep")
	}
	key, err := newKey(signer, KindSecureEnclave)
	if err != nil {
		return nil, nil, err
	}
	return key, blob, nil
}

func newSoftwareKey() (*Key, []byte, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("make a device key: %w", err)
	}
	material, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, fmt.Errorf("make a device key: %w", err)
	}
	key, err := newKey(private, KindSoftware)
	if err != nil {
		return nil, nil, err
	}
	return key, material, nil
}

func newKey(signer crypto.Signer, kind string) (*Key, error) {
	if signer == nil {
		return nil, errors.New("the device key is missing")
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || public == nil || public.Curve != elliptic.P256() {
		return nil, errors.New("the device key is not a P-256 key")
	}
	point, err := public.Bytes()
	if err != nil || len(point) != 65 {
		return nil, errors.New("the device key's public half cannot be read")
	}
	return &Key{signer: signer, public: public, point: point, kind: kind}, nil
}

// selfTest signs once and checks the signature, so a key that cannot sign
// is found when it is made and not at the first request.
func selfTest(key *Key) error {
	digest := sha256.Sum256([]byte("phase device key self-test"))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return fmt.Errorf("the device key cannot sign: %w", err)
	}
	if !ecdsa.VerifyASN1(key.public, digest[:], signature) {
		return errors.New("the device key's signature does not verify")
	}
	return nil
}

func (s Store) save(key *Key, material []byte, insecureStorage bool) error {
	path, err := s.path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Directory, 0o700); err != nil {
		return fmt.Errorf("create the Phase config directory: %w", err)
	}
	secret := base64.StdEncoding.EncodeToString(material)
	record := fileRecord{Version: recordVersion, Kind: key.kind, PublicKey: key.PublicKeyHex(), Storage: storageFile, Secret: secret}
	if !insecureStorage && s.Keyring != nil {
		value, err := json.Marshal(keyringRecord{Version: recordVersion, Kind: key.kind, PublicKey: record.PublicKey, Secret: secret})
		if err != nil {
			return err
		}
		if s.Keyring.Set(keyringService, keyringUser, string(value)) == nil {
			record.Storage, record.Secret = storageKeyring, ""
		}
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile0600(path, append(data, '\n')); err != nil {
		if record.Storage == storageKeyring {
			_ = s.Keyring.Delete(keyringService, keyringUser)
		}
		return fmt.Errorf("write the device key file: %w", err)
	}
	if record.Storage == storageFile && s.Keyring != nil {
		// An earlier key in the keystore is no longer the device key.
		_ = s.Keyring.Delete(keyringService, keyringUser)
	}
	return nil
}

// Delete removes the device key from the keystore and the config directory.
// A key that is not there is not an error. ErrKeystoreUnreachable means the
// key is on record as kept in a keystore that did not answer, so it is still
// there; the file is removed all the same.
func (s Store) Delete() error {
	record, readErr := s.readFile()
	var keystoreErr error
	if s.Keyring != nil {
		err := s.Keyring.Delete(keyringService, keyringUser)
		if err != nil && !errors.Is(err, gokeyring.ErrNotFound) && readErr == nil && record.Storage == storageKeyring {
			keystoreErr = ErrKeystoreUnreachable
		}
	} else if readErr == nil && record.Storage == storageKeyring {
		keystoreErr = ErrKeystoreUnreachable
	}
	if path, err := s.path(); err == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(keystoreErr, fmt.Errorf("remove the device key file: %w", err))
		}
	}
	return keystoreErr
}

// writeFile0600 replaces path in one rename, so a command that reads the key
// while a login writes it sees the old file or the new one, whole.
func writeFile0600(path string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
