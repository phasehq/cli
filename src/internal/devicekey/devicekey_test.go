package devicekey

import (
	"bytes"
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
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	gokeyring "github.com/zalando/go-keyring"
)

// TestMain gives every test go-keyring's in-memory keystore before anything
// can ask the system's own. No test here builds a Store with the real
// Secure Enclave except the one that is switched on by hand.
func TestMain(m *testing.M) {
	gokeyring.MockInit()
	os.Exit(m.Run())
}

// fakeHardware stands in for a hardware key store: its keys are software
// keys, and its blob is the key behind a marker only it understands.
type fakeHardware struct {
	createErr  error
	restoreErr error
	// brokenSigner makes keys whose signatures do not verify.
	brokenSigner bool
	created      int
	restored     int
}

const fakeBlobMarker = "fake-hardware:"

func (h *fakeHardware) Create() (crypto.Signer, []byte, error) {
	h.created++
	if h.createErr != nil {
		return nil, nil, h.createErr
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return h.signer(key), append([]byte(fakeBlobMarker), der...), nil
}

func (h *fakeHardware) Restore(blob []byte) (crypto.Signer, error) {
	h.restored++
	if h.restoreErr != nil {
		return nil, h.restoreErr
	}
	if !bytes.HasPrefix(blob, []byte(fakeBlobMarker)) {
		return nil, errors.New("not a blob of this hardware")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blob[len(fakeBlobMarker):])
	if err != nil {
		return nil, err
	}
	return h.signer(parsed.(*ecdsa.PrivateKey)), nil
}

func (h *fakeHardware) signer(key *ecdsa.PrivateKey) crypto.Signer {
	if h.brokenSigner {
		return brokenSigner{key}
	}
	return key
}

type brokenSigner struct{ key *ecdsa.PrivateKey }

func (b brokenSigner) Public() crypto.PublicKey { return &b.key.PublicKey }
func (b brokenSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	other := sha256.Sum256([]byte("something else"))
	return ecdsa.SignASN1(rand.Reader, b.key, other[:])
}

func mockKeyring(t *testing.T) OSKeyring {
	t.Helper()
	gokeyring.MockInit()
	t.Cleanup(gokeyring.MockInit)
	return OSKeyring{}
}

func brokenKeyring(t *testing.T) OSKeyring {
	t.Helper()
	gokeyring.MockInitWithError(errors.New("secret service unreachable"))
	t.Cleanup(gokeyring.MockInit)
	return OSKeyring{}
}

func readRecord(t *testing.T, directory string) fileRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, FileName))
	if err != nil {
		t.Fatal(err)
	}
	var record fileRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

func signsAndVerifies(t *testing.T, key *Key) {
	t.Helper()
	digest := sha256.Sum256([]byte("a request"))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], signature) {
		t.Fatal("the key's signature does not verify with its public key")
	}
}

func TestAMachineWithNoKeyHasNone(t *testing.T) {
	store := Store{Directory: t.TempDir(), Keyring: mockKeyring(t)}
	if _, err := store.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load = %v, want ErrNotFound", err)
	}
	if store.Exists() {
		t.Fatal("a machine with no key file was said to have a device key")
	}
	if _, err := (Store{}).Load(); err == nil {
		t.Fatal("a store with no directory loaded a key")
	}
	if _, _, err := (Store{}).LoadOrCreate(false); err == nil {
		t.Fatal("a store with no directory made a key")
	}
}

func TestSoftwareKeyIsKeptInTheKeyringAndReused(t *testing.T) {
	directory := t.TempDir()
	store := Store{Directory: directory, Keyring: mockKeyring(t)}
	key, created, err := store.LoadOrCreate(false)
	if err != nil || !created {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	if key.Kind() != KindSoftware {
		t.Fatalf("kind = %q, want software", key.Kind())
	}
	signsAndVerifies(t, key)

	// The public key is the uncompressed point in lowercase hex, and the
	// fingerprint the first 16 hex characters of its SHA-256.
	publicHex := key.PublicKeyHex()
	point, err := hex.DecodeString(publicHex)
	if err != nil || len(point) != 65 || point[0] != 4 || len(publicHex) != 130 || publicHex != strings.ToLower(publicHex) {
		t.Fatalf("public key = %q", publicHex)
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point); err != nil {
		t.Fatalf("the public key is not a P-256 point: %v", err)
	}
	digest := sha256.Sum256(point)
	if key.Fingerprint() != hex.EncodeToString(digest[:8]) {
		t.Fatalf("fingerprint = %q", key.Fingerprint())
	}

	// The file says where the key is and holds nothing secret.
	record := readRecord(t, directory)
	if record.Storage != storageKeyring || record.Secret != "" || record.Kind != KindSoftware || record.PublicKey != publicHex {
		t.Fatalf("file record = %+v", record)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(directory, FileName))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("device-key.json mode = %v (%v), want 0600", info.Mode().Perm(), err)
		}
	}
	// The key itself is in the keystore under the device key's own name.
	stored, err := gokeyring.Get("phase-cli-device-key", "private-key-v1")
	if err != nil || !strings.Contains(stored, publicHex) {
		t.Fatalf("keystore entry missing: %v", err)
	}

	// A later login and a later command get the same key.
	again, created, err := store.LoadOrCreate(false)
	if err != nil || created || again.PublicKeyHex() != publicHex {
		t.Fatalf("second LoadOrCreate: created = %v, err = %v", created, err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.PublicKeyHex() != publicHex || !store.Exists() {
		t.Fatalf("Load: %v", err)
	}
	signsAndVerifies(t, loaded)
}

func TestKeyGoesToTheFileWhenThereIsNoKeyring(t *testing.T) {
	for name, store := range map[string]Store{
		"no keyring at all":              {Directory: t.TempDir()},
		"a keyring that does not answer": {Directory: t.TempDir(), Keyring: brokenKeyring(t)},
	} {
		key, created, err := store.LoadOrCreate(false)
		if err != nil || !created {
			t.Fatalf("%s: created = %v, err = %v", name, created, err)
		}
		record := readRecord(t, store.Directory)
		if record.Storage != storageFile || record.Secret == "" || record.PublicKey != key.PublicKeyHex() {
			t.Fatalf("%s: file record storage = %q", name, record.Storage)
		}
		if runtime.GOOS != "windows" {
			info, _ := os.Stat(filepath.Join(store.Directory, FileName))
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s: device-key.json mode = %v, want 0600", name, info.Mode().Perm())
			}
		}
		loaded, err := store.Load()
		if err != nil || loaded.PublicKeyHex() != key.PublicKeyHex() {
			t.Fatalf("%s: Load: %v", name, err)
		}
		signsAndVerifies(t, loaded)
	}
}

func TestInsecureStorageKeepsANewKeyInTheFile(t *testing.T) {
	directory := t.TempDir()
	store := Store{Directory: directory, Keyring: mockKeyring(t)}
	key, _, err := store.LoadOrCreate(true)
	if err != nil {
		t.Fatal(err)
	}
	if record := readRecord(t, directory); record.Storage != storageFile || record.Secret == "" {
		t.Fatalf("file record storage = %q, want the key in the file", record.Storage)
	}
	if _, err := gokeyring.Get(keyringService, keyringUser); !errors.Is(err, gokeyring.ErrNotFound) {
		t.Fatalf("the key was also put in the keystore: %v", err)
	}
	// A key that is already there is reused wherever it is kept.
	again, created, err := store.LoadOrCreate(false)
	if err != nil || created || again.PublicKeyHex() != key.PublicKeyHex() {
		t.Fatalf("the key in the file was not reused: created = %v, err = %v", created, err)
	}
}

func TestHardwareKeyKeepsOnlyItsBlob(t *testing.T) {
	directory := t.TempDir()
	hardware := &fakeHardware{}
	store := Store{Directory: directory, Keyring: mockKeyring(t), Hardware: hardware}
	key, created, err := store.LoadOrCreate(false)
	if err != nil || !created {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	if key.Kind() != KindSecureEnclave {
		t.Fatalf("kind = %q, want secure_enclave", key.Kind())
	}
	signsAndVerifies(t, key)
	if record := readRecord(t, directory); record.Kind != KindSecureEnclave || record.Storage != storageKeyring || record.Secret != "" {
		t.Fatalf("file record = %+v", record)
	}
	stored, err := gokeyring.Get(keyringService, keyringUser)
	if err != nil {
		t.Fatal(err)
	}
	var entry keyringRecord
	if err := json.Unmarshal([]byte(stored), &entry); err != nil || entry.Kind != KindSecureEnclave {
		t.Fatalf("keystore entry kind = %q (%v)", entry.Kind, err)
	}

	// A new process restores the key from the blob and gets the same one.
	fresh := Store{Directory: directory, Keyring: OSKeyring{}, Hardware: &fakeHardware{}}
	loaded, err := fresh.Load()
	if err != nil || loaded.PublicKeyHex() != key.PublicKeyHex() || loaded.Kind() != KindSecureEnclave {
		t.Fatalf("Load in a new process: %v", err)
	}
	signsAndVerifies(t, loaded)
	again, created, err := fresh.LoadOrCreate(false)
	if err != nil || created || again.PublicKeyHex() != key.PublicKeyHex() {
		t.Fatalf("the hardware key was not reused: created = %v, err = %v", created, err)
	}
}

func TestSoftwareKeyWhenTheHardwareFails(t *testing.T) {
	for name, hardware := range map[string]*fakeHardware{
		"it makes no key":                    {createErr: errors.New("no Secure Enclave here")},
		"its key cannot be read back":        {restoreErr: errors.New("the blob was not accepted")},
		"its key's signatures do not verify": {brokenSigner: true},
	} {
		directory := t.TempDir()
		store := Store{Directory: directory, Keyring: mockKeyring(t), Hardware: hardware}
		key, created, err := store.LoadOrCreate(false)
		if err != nil || !created {
			t.Fatalf("%s: created = %v, err = %v", name, created, err)
		}
		if hardware.created != 1 {
			t.Fatalf("%s: the hardware was asked %d times, want once", name, hardware.created)
		}
		if key.Kind() != KindSoftware {
			t.Fatalf("%s: kind = %q, want software", name, key.Kind())
		}
		signsAndVerifies(t, key)
		record := readRecord(t, directory)
		if record.Kind != KindSoftware || record.PublicKey != key.PublicKeyHex() {
			t.Fatalf("%s: file record = %+v", name, record)
		}
		loaded, err := store.Load()
		if err != nil || loaded.PublicKeyHex() != key.PublicKeyHex() {
			t.Fatalf("%s: Load: %v", name, err)
		}
	}
}

// A key made on another Mac, or by a system with a hardware store this one
// lacks, cannot be used: a command goes on unsigned, and the next login
// replaces it.
func TestAKeyThatCannotBeUsedIsReplacedAtTheNextLogin(t *testing.T) {
	directory := t.TempDir()
	keyring := mockKeyring(t)
	first, _, err := (Store{Directory: directory, Keyring: keyring, Hardware: &fakeHardware{}}).LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}

	softwareOnly := Store{Directory: directory, Keyring: keyring}
	if _, err := softwareOnly.Load(); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("Load = %v, want an error that is not ErrNotFound", err)
	}
	moved := Store{Directory: directory, Keyring: keyring, Hardware: &fakeHardware{restoreErr: errors.New("another machine's blob")}}
	if _, err := moved.Load(); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("Load = %v, want an error that is not ErrNotFound", err)
	}

	replaced, created, err := softwareOnly.LoadOrCreate(false)
	if err != nil || !created || replaced.PublicKeyHex() == first.PublicKeyHex() || replaced.Kind() != KindSoftware {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	loaded, err := softwareOnly.Load()
	if err != nil || loaded.PublicKeyHex() != replaced.PublicKeyHex() {
		t.Fatalf("Load after replacement: %v", err)
	}
}

// A keystore that does not answer just now (a locked keychain, an SSH
// session with no keystore to speak to) still holds the key. A login then
// must not make another: every token pinned to the first would stop working,
// and the new key would land in a file because the keystore took nothing.
func TestAKeyInAKeystoreThatDoesNotAnswerIsNotReplaced(t *testing.T) {
	directory := t.TempDir()
	store := Store{Directory: directory, Keyring: mockKeyring(t)}
	first, _, err := store.LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	before := readRecord(t, directory)
	kept, err := gokeyring.Get(keyringService, keyringUser)
	if err != nil {
		t.Fatal(err)
	}

	gokeyring.MockInitWithError(errors.New("secret service unreachable"))
	if _, err := store.Load(); !errors.Is(err, ErrKeystoreUnreachable) {
		t.Fatalf("Load = %v, want ErrKeystoreUnreachable", err)
	}
	for _, insecureStorage := range []bool{false, true} {
		key, created, err := store.LoadOrCreate(insecureStorage)
		if key != nil || created || !errors.Is(err, ErrKeystoreUnreachable) || !strings.Contains(err.Error(), "secret service unreachable") {
			t.Fatalf("LoadOrCreate(%v) = %v, created %v, err %v", insecureStorage, key, created, err)
		}
	}
	if after := readRecord(t, directory); after != before {
		t.Fatalf("the record changed: %+v", after)
	}

	// The keystore answers again, and the key is the one it always was.
	gokeyring.MockInit()
	if err := gokeyring.Set(keyringService, keyringUser, kept); err != nil {
		t.Fatal(err)
	}
	again, created, err := store.LoadOrCreate(false)
	if err != nil || created || again.PublicKeyHex() != first.PublicKeyHex() {
		t.Fatalf("after the keystore came back: created %v, err %v", created, err)
	}

	// A keystore that answers and no longer has the key is another matter:
	// that key is gone for good, and the next login makes a new one.
	if err := gokeyring.Delete(keyringService, keyringUser); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil || errors.Is(err, ErrKeystoreUnreachable) || errors.Is(err, ErrNotFound) {
		t.Fatalf("Load with the key gone from the keystore = %v", err)
	}
	replaced, created, err := store.LoadOrCreate(false)
	if err != nil || !created || replaced.PublicKeyHex() == first.PublicKeyHex() {
		t.Fatalf("with the key gone from the keystore: created %v, err %v", created, err)
	}
}

// Two first logins at once end with one key, which both of them hold.
func TestLoginsAtOnceMakeOneKey(t *testing.T) {
	store := Store{Directory: t.TempDir()}
	const logins = 8
	keys, made := make([]string, logins), make([]bool, logins)
	var group sync.WaitGroup
	for i := range logins {
		group.Add(1)
		go func() {
			defer group.Done()
			key, created, err := store.LoadOrCreate(false)
			if err != nil {
				t.Errorf("login %d: %v", i, err)
				return
			}
			keys[i], made[i] = key.PublicKeyHex(), created
		}()
	}
	group.Wait()
	onRecord, err := store.Load()
	if err != nil {
		t.Fatalf("Load after the logins: %v", err)
	}
	creations := 0
	for i := range logins {
		if keys[i] != onRecord.PublicKeyHex() {
			t.Fatalf("login %d holds a key that is not the one on record", i)
		}
		if made[i] {
			creations++
		}
	}
	if creations != 1 {
		t.Fatalf("%d logins made a key, want 1", creations)
	}
}

func TestLoadRefusesARecordThatDoesNotMatchItsKey(t *testing.T) {
	directory := t.TempDir()
	keyring := mockKeyring(t)
	store := Store{Directory: directory, Keyring: keyring}
	key, _, err := store.LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, FileName)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := (Store{Directory: t.TempDir()}).LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}

	for name, content := range map[string]string{
		"another public key on record": strings.Replace(string(original), key.PublicKeyHex(), other.PublicKeyHex(), 1),
		"another kind on record":       strings.Replace(string(original), `"software"`, `"secure_enclave"`, 1),
		"an unknown storage":           strings.Replace(string(original), `"keyring"`, `"elsewhere"`, 1),
		"another version":              strings.Replace(string(original), `"version": 1`, `"version": 2`, 1),
		"not JSON":                     "{",
		"too large":                    strings.Repeat(" ", maxFileBytes+1),
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load(); err == nil || errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: Load = %v, want an error that is not ErrNotFound", name, err)
		}
	}

	// The record is right but the keystore holds something else.
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"not JSON":       "not a record",
		"an empty key":   `{"version":1,"kind":"software","publicKey":"` + key.PublicKeyHex() + `","secret":""}`,
		"a broken key":   `{"version":1,"kind":"software","publicKey":"` + key.PublicKeyHex() + `","secret":"AAAA"}`,
		"not base64":     `{"version":1,"kind":"software","publicKey":"` + key.PublicKeyHex() + `","secret":"***"}`,
		"another's key":  `{"version":1,"kind":"software","publicKey":"` + other.PublicKeyHex() + `","secret":"AAAA"}`,
		"an old version": `{"version":0,"kind":"software","publicKey":"` + key.PublicKeyHex() + `","secret":"AAAA"}`,
	} {
		if err := keyring.Set(keyringService, keyringUser, value); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load(); err == nil || errors.Is(err, ErrNotFound) {
			t.Fatalf("keystore holds %s: Load = %v, want an error that is not ErrNotFound", name, err)
		}
	}
	// A key in the keystore that is whole, but not the one on record.
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(stranger)
	swapped, _ := json.Marshal(keyringRecord{Version: 1, Kind: KindSoftware, PublicKey: key.PublicKeyHex(), Secret: encodeForTest(der)})
	if err := keyring.Set(keyringService, keyringUser, string(swapped)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil || !strings.Contains(err.Error(), "not the one on record") {
		t.Fatalf("a swapped key: Load = %v", err)
	}
}

func TestAKeyOfAnotherCurveIsRefused(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newKey(p384, KindSoftware); err == nil {
		t.Fatal("a P-384 key was taken for a device key")
	}
	der, _ := x509.MarshalPKCS8PrivateKey(p384)
	if _, err := (Store{}).restore(KindSoftware, der); err == nil {
		t.Fatal("a stored P-384 key was restored")
	}
	if _, err := (Store{}).restore("tpm", der); err == nil {
		t.Fatal("a key of an unknown kind was restored")
	}
}

func TestDeleteRemovesTheKeyFromTheKeyringAndTheFile(t *testing.T) {
	directory := t.TempDir()
	store := Store{Directory: directory, Keyring: mockKeyring(t)}
	if _, _, err := store.LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("device-key.json is still there: %v", err)
	}
	if _, err := gokeyring.Get(keyringService, keyringUser); !errors.Is(err, gokeyring.ErrNotFound) {
		t.Fatalf("the key is still in the keystore: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after Delete = %v", err)
	}
	// Deleting again, or on a machine that never had a key, is not an error.
	if err := store.Delete(); err != nil {
		t.Fatalf("a second Delete: %v", err)
	}
	if err := (Store{Directory: t.TempDir()}).Delete(); err != nil {
		t.Fatalf("Delete with no key and no keyring: %v", err)
	}
}

func TestDeleteSaysWhenTheKeystoreHoldingTheKeyDidNotAnswer(t *testing.T) {
	directory := t.TempDir()
	if _, _, err := (Store{Directory: directory, Keyring: mockKeyring(t)}).LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	unreachable := Store{Directory: directory, Keyring: brokenKeyring(t)}
	if err := unreachable.Delete(); !errors.Is(err, ErrKeystoreUnreachable) {
		t.Fatalf("Delete = %v, want ErrKeystoreUnreachable", err)
	}
	if _, err := os.Stat(filepath.Join(directory, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("device-key.json was left behind: %v", err)
	}
	// A machine whose key was in the file, or that had none, has nothing in
	// the keystore to speak of.
	fileOnly := t.TempDir()
	if _, _, err := (Store{Directory: fileOnly}).LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	if err := (Store{Directory: fileOnly, Keyring: brokenKeyring(t)}).Delete(); err != nil {
		t.Fatalf("Delete of a key kept in the file: %v", err)
	}
	if err := (Store{Directory: t.TempDir(), Keyring: brokenKeyring(t)}).Delete(); err != nil {
		t.Fatalf("Delete with no key: %v", err)
	}
}

// A new key in the file replaces an earlier one in the keystore, which is
// then no longer anybody's.
func TestAKeyMovedToTheFileLeavesNoneInTheKeyring(t *testing.T) {
	directory := t.TempDir()
	keyring := mockKeyring(t)
	if _, _, err := (Store{Directory: directory, Keyring: keyring, Hardware: &fakeHardware{}}).LoadOrCreate(false); err != nil {
		t.Fatal(err)
	}
	// The same directory on a system that cannot use the hardware key, with
	// plain storage chosen.
	replaced, created, err := (Store{Directory: directory, Keyring: keyring}).LoadOrCreate(true)
	if err != nil || !created || replaced.Kind() != KindSoftware {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	if _, err := gokeyring.Get(keyringService, keyringUser); !errors.Is(err, gokeyring.ErrNotFound) {
		t.Fatalf("the earlier key is still in the keystore: %v", err)
	}
}

func TestTheZeroStoreTouchesNoKeystoreAndNoHardware(t *testing.T) {
	// A keystore that fails every call would fail this test if it were asked.
	brokenKeyring(t)
	directory := t.TempDir()
	key, created, err := (Store{Directory: directory}).LoadOrCreate(false)
	if err != nil || !created || key.Kind() != KindSoftware {
		t.Fatalf("created = %v, err = %v", created, err)
	}
	if record := readRecord(t, directory); record.Storage != storageFile {
		t.Fatalf("storage = %q, want file", record.Storage)
	}
}

func TestKeyNeverPrintsItsMaterial(t *testing.T) {
	directory := t.TempDir()
	key, _, err := (Store{Directory: directory}).LoadOrCreate(false)
	if err != nil {
		t.Fatal(err)
	}
	secret := readRecord(t, directory).Secret
	for _, printed := range []string{key.String(), key.GoString()} {
		if strings.Contains(printed, secret) || !strings.Contains(printed, key.Fingerprint()) {
			t.Fatalf("printed key = %q", printed)
		}
	}
}

func encodeForTest(der []byte) string { return base64.StdEncoding.EncodeToString(der) }
