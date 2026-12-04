//go:build darwin

package helper

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Where the helper lives once installed. Everything is owned by root, so the user
// can't swap the program that runs with root's privileges.
const (
	Label         = "dev.phase.tunnel"
	InstalledPath = "/Library/PrivilegedHelperTools/dev.phase.tunnel"
	PlistPath     = "/Library/LaunchDaemons/dev.phase.tunnel.plist"
	SocketPath    = "/var/run/dev.phase.tunnel.sock"
	LogPath       = "/Library/Logs/dev.phase.tunnel.log"
)

// codesignPath is the system's own codesign, by its full path, so nothing on PATH can
// stand in for it while the installer runs as root. Tests replace it.
var codesignPath = "/usr/bin/codesign"

// harden signs a copy of the program so that it runs hardened: the kernel then loads
// nothing into it but the system's own libraries, ignores the loader's environment,
// and lets no debugger attach. That is what lets the helper take a process running
// this file for its engine (systemPeers.Engine): a file only root can change, and a
// process nothing else can get inside. The signature names no one. It needs no
// certificate, and the helper compares the code itself.
func harden(path string) error {
	output, err := exec.Command(codesignPath, "--force", "--sign", "-", "--options", "runtime", "--identifier", Label, path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s couldn't sign it (%w): %s", codesignPath, err, strings.TrimSpace(string(output)))
	}
	return nil
}

// Supported reports whether this system has a helper.
func Supported() bool { return true }

const plistTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>tunnel</string>
		<string>helper</string>
		<string>--uid</string>
		<string>%d</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`

// CheckInstallSource refuses a program that sudo would run as root, and Install
// would copy in as the helper, when anyone but root and this user could replace it:
// the program itself, by its real path, and the folder it is in.
func CheckInstallSource(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for _, target := range []string{resolved, filepath.Dir(resolved)} {
		info, err := os.Stat(target)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("can't tell who owns %s", target)
		}
		owner := int(stat.Uid)
		if (owner != 0 && owner != os.Getuid()) || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be changed by users other than you and root, and sudo would run it as root. "+
				"Make it changeable only by you or root (for example: chmod go-w %s), then run this again", target, target)
		}
	}
	return nil
}

// Install copies the running program into place and starts it at boot. It runs as root.
func Install(uid int) error {
	if os.Geteuid() != 0 {
		return errors.New("installing the helper needs root")
	}
	if uid <= 0 {
		return errors.New("the helper needs the user it serves")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// The copy is made and protected first. Until that has worked nothing is
	// touched: a helper that is running keeps running.
	prepared, err := prepareExecutable(self, InstalledPath)
	if err != nil {
		return fmt.Errorf("copy the helper into place: %w", err)
	}
	stopService()
	if err := os.Rename(prepared, InstalledPath); err != nil {
		os.Remove(prepared)
		return fmt.Errorf("copy the helper into place: %w", err)
	}
	plist := fmt.Sprintf(plistTemplate, Label, InstalledPath, uid, LogPath, LogPath)
	if err := writeRootFile(PlistPath, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("write the helper's launch settings: %w", err)
	}
	if err := startService(); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(SocketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("the helper didn't start; see %s", LogPath)
}

// launchctlPath is the system's own launchctl, by its full path. Tests replace it.
var launchctlPath = "/bin/launchctl"

// How long stopService waits for launchd to let go of the helper, and how often
// and how long startService tries to start it. Tests shorten them.
var (
	serviceStopWait   = 15 * time.Second
	serviceStartTries = 20
	serviceStartPause = 500 * time.Millisecond
)

// stopService asks launchd to stop the helper and waits until launchd no longer
// knows it. launchd answers the request before the helper has gone, and refuses
// to start a service it is still taking down ("Bootstrap failed: 5: Input/output
// error"). An update that started the new helper at once failed that way and left
// the machine with none.
func stopService() {
	_ = exec.Command(launchctlPath, "bootout", "system/"+Label).Run()
	for deadline := time.Now().Add(serviceStopWait); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		// print fails once launchd has no such service.
		if exec.Command(launchctlPath, "print", "system/"+Label).Run() != nil {
			return
		}
	}
}

// startService has launchd start the helper, and tries again for a while when it
// refuses: a helper that was stopped a moment ago may still be on its way out.
func startService() error {
	var failure error
	for try := 0; try < serviceStartTries; try++ {
		if try > 0 {
			time.Sleep(serviceStartPause)
		}
		output, err := exec.Command(launchctlPath, "bootstrap", "system", PlistPath).CombinedOutput()
		if err == nil {
			return nil
		}
		failure = fmt.Errorf("start the helper: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return failure
}

// Uninstall stops the helper and removes it. It runs as root.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("removing the helper needs root")
	}
	stopService()
	for _, path := range []string{PlistPath, InstalledPath, SocketPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Installed reports whether the helper's files are in place.
func Installed() bool {
	_, err := os.Stat(PlistPath)
	return err == nil
}

// prepareExecutable makes the copy of the program that is to be the helper, beside
// where it goes, and returns where it is: hardened, and root's. The caller renames
// it into place. When it fails nothing is left behind.
func prepareExecutable(source, target string) (prepared string, err error) {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	in, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	temporary := target + ".new." + strconv.Itoa(os.Getpid())
	out, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(temporary)
		return "", err
	}
	if err := out.Close(); err != nil {
		os.Remove(temporary)
		return "", err
	}
	// Hardened before it is in place, and never in place if that fails: a copy that
	// isn't hardened is a helper that lets nothing attach.
	if err := harden(temporary); err != nil {
		os.Remove(temporary)
		return "", fmt.Errorf("protect the helper against other programs: %w", err)
	}
	if err := installOwnership(temporary); err != nil {
		os.Remove(temporary)
		return "", err
	}
	return temporary, nil
}

// installOwnership gives the copy to root, for everyone to run and only root to
// change. Signing may have written the file anew, so it is set after that. Tests
// replace it: they don't run as root.
var installOwnership = func(path string) error {
	if err := os.Chown(path, 0, 0); err != nil {
		return err
	}
	return os.Chmod(path, 0o755)
}

func writeRootFile(path string, content []byte, mode os.FileMode) error {
	temporary := path + ".new." + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(temporary, content, mode); err != nil {
		return err
	}
	if err := os.Chown(temporary, 0, 0); err != nil {
		os.Remove(temporary)
		return err
	}
	return os.Rename(temporary, path)
}
