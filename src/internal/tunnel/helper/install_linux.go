//go:build linux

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

	"golang.org/x/sys/unix"
)

// Where the helper lives once installed. Everything is root's, so the user can't
// swap the program that runs with root's privileges.
const (
	Label = "phase-tunnel"
	// Group is the group the helper knows its engine by. Nobody is a member of it.
	Group         = "phase-tunnel"
	InstalledPath = "/usr/local/libexec/phase-tunnel"
	UnitPath      = "/etc/systemd/system/phase-tunnel.service"
	SocketPath    = "/run/phase-tunnel.sock"
	LogPath       = "/var/log/phase-tunnel.log"
	// PIDPath records the helper's process where no service manager keeps it.
	PIDPath = "/run/phase-tunnel.pid"
)

// Supported reports whether this system has a helper.
func Supported() bool { return true }

const unitTemplate = `[Unit]
Description=Phase tunnel helper
Documentation=https://docs.phase.dev
After=network.target

[Service]
Type=simple
ExecStart=%s tunnel helper --uid %d
Restart=always
RestartSec=1
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`

// The system's own tools, by their full paths, so nothing on PATH can stand in for
// them while the installer runs as root. The first that is there is used. Tests
// replace them.
var (
	systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	groupaddPaths  = []string{"/usr/sbin/groupadd", "/sbin/groupadd", "/usr/bin/groupadd"}
	addgroupPaths  = []string{"/usr/sbin/addgroup", "/sbin/addgroup", "/bin/addgroup"}
	groupdelPaths  = []string{"/usr/sbin/groupdel", "/sbin/groupdel", "/usr/bin/groupdel"}
	delgroupPaths  = []string{"/usr/sbin/delgroup", "/sbin/delgroup", "/bin/delgroup"}
	// systemdRunning is the directory that is there exactly when systemd is this
	// machine's service manager.
	systemdRunning = "/run/systemd/system"
)

func firstTool(paths []string) string {
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// hasSystemd reports whether systemd keeps this machine's services.
func hasSystemd() bool {
	info, err := os.Stat(systemdRunning)
	return err == nil && info.IsDir() && firstTool(systemctlPaths) != ""
}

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

// Install copies the running program into place, gives the copy the group the
// helper knows its engine by, and starts the helper. It runs as root.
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
	group, err := ensureGroup()
	if err != nil {
		return err
	}
	// The copy is made and protected first. Until that has worked nothing is
	// touched: a helper that is running keeps running.
	prepared, err := prepareExecutable(self, InstalledPath, group)
	if err != nil {
		return fmt.Errorf("copy the helper into place: %w", err)
	}
	stopService()
	retire(InstalledPath)
	if err := os.Rename(prepared, InstalledPath); err != nil {
		os.Remove(prepared)
		return fmt.Errorf("copy the helper into place: %w", err)
	}
	if err := startService(uid); err != nil {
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

// retire takes the group's bit off a copy that is about to be replaced or removed.
// The bit belongs to the file, not to its name, so a second name someone gave the
// old file loses it too, and an earlier build can't be kept alive as the engine.
func retire(path string) {
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		_ = os.Chmod(path, 0o755)
	}
}

// ensureGroup finds the helper's group, or makes it. A group of that name which
// has a member isn't used: any program of that user's could pass for the engine.
func ensureGroup() (int, error) {
	if gid, found := lookupGroup(Group); found {
		if members := groupMembers(gid); members != "" {
			return 0, fmt.Errorf("the group %s has members (%s). It has to have none: remove them, then run this again", Group, members)
		}
		return gid, nil
	}
	var failure error
	if tool := firstTool(groupaddPaths); tool != "" {
		output, err := exec.Command(tool, "--system", Group).CombinedOutput()
		if err == nil {
			failure = nil
		} else {
			failure = fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(output)))
		}
	} else if tool := firstTool(addgroupPaths); tool != "" {
		// BusyBox's, as on Alpine.
		output, err := exec.Command(tool, "-S", Group).CombinedOutput()
		if err != nil {
			failure = fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(output)))
		}
	} else {
		failure = errors.New("neither groupadd nor addgroup is installed")
	}
	if gid, found := lookupGroup(Group); found {
		return gid, nil
	}
	if failure == nil {
		failure = errors.New("the group isn't listed after it was made")
	}
	return 0, fmt.Errorf("make the group %s: %w", Group, failure)
}

// lookupGroup reads a group's number from the machine's own list.
func lookupGroup(name string) (int, bool) {
	content, err := os.ReadFile(groupFilePath)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 3 && fields[0] == name {
			if gid, err := strconv.Atoi(fields[2]); err == nil && gid > 0 {
				return gid, true
			}
		}
	}
	return 0, false
}

// installMounted reports the mount options of the filesystem a path is on. Tests
// replace it.
var installMounted = func(path string) (flags int64, err error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return 0, err
	}
	return int64(stat.Flags), nil
}

// prepareExecutable makes the copy of the program that is to be the helper, beside
// where it goes, and returns where it is: root's, of the helper's group, and
// giving that group to what is started from it. The caller renames it into place.
// When it fails nothing is left behind.
func prepareExecutable(source, target string, group int) (prepared string, err error) {
	directory := filepath.Dir(target)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return "", err
	}
	// A filesystem mounted nosuid ignores the bit the helper knows its engine by,
	// so a helper installed there would let nothing attach.
	if flags, err := installMounted(directory); err == nil && flags&unix.ST_NOSUID != 0 {
		return "", fmt.Errorf("%s is on a filesystem mounted nosuid, which ignores the group the helper knows its engine by", directory)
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
	if err := installOwnership(temporary, group); err != nil {
		os.Remove(temporary)
		return "", fmt.Errorf("protect the helper against other programs: %w", err)
	}
	return temporary, nil
}

// installOwnership gives the copy to root and the helper's group, for everyone to
// run, only root to change, and with the group's bit. The bit is set last: giving
// a file to someone else clears it. Tests replace it: they don't run as root.
var installOwnership = func(path string, group int) error {
	if err := os.Chown(path, 0, group); err != nil {
		return err
	}
	return os.Chmod(path, 0o755|os.ModeSetgid)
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

func systemctl(arguments ...string) error {
	output, err := exec.Command(firstTool(systemctlPaths), arguments...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

// startService has systemd start the helper, now and at every boot. Where systemd
// isn't the service manager the helper is started here, on its own, and runs until
// the machine restarts: nothing brings it back after that but phase up, in a
// terminal, where it can ask for the password again.
func startService(uid int) error {
	if hasSystemd() {
		unit := fmt.Sprintf(unitTemplate, InstalledPath, uid)
		if err := writeRootFile(UnitPath, []byte(unit), 0o644); err != nil {
			return fmt.Errorf("write the helper's service: %w", err)
		}
		if err := systemctl("daemon-reload"); err != nil {
			return fmt.Errorf("start the helper: %w", err)
		}
		if err := systemctl("enable", "--now", Label+".service"); err != nil {
			return fmt.Errorf("start the helper: %w", err)
		}
		return nil
	}
	command := exec.Command(InstalledPath, "tunnel", "helper", "--uid", strconv.Itoa(uid))
	// A session of its own, so it outlives the installer and the terminal.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start the helper: %w", err)
	}
	pid := command.Process.Pid
	_ = command.Process.Release()
	if err := writeRootFile(PIDPath, []byte(strconv.Itoa(pid)+"\n"), 0o644); err != nil {
		return fmt.Errorf("record the helper's process: %w", err)
	}
	return nil
}

// stopService stops the helper and waits until it has gone.
func stopService() {
	if hasSystemd() {
		if _, err := os.Stat(UnitPath); err == nil {
			_ = systemctl("stop", Label+".service")
		}
	}
	// One that was started without systemd, here or before systemd was there.
	content, err := os.ReadFile(PIDPath)
	if err != nil {
		return
	}
	defer os.Remove(PIDPath)
	pid, err := strconv.Atoi(strings.TrimSpace(string(content)))
	if err != nil || pid <= 1 || !helperProcess(pid) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	for deadline := time.Now().Add(serviceStopWait); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if !helperProcess(pid) {
			return
		}
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// serviceStopWait is how long stopService gives a helper to leave the machine as
// it found it before it is killed. Tests shorten it.
var serviceStopWait = 15 * time.Second

// helperProcess reports whether a process is a helper: the installed copy, or one
// that was replaced while it ran, started as the helper.
func helperProcess(pid int) bool {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return false
	}
	arguments := strings.Split(strings.TrimRight(string(content), "\x00"), "\x00")
	return len(arguments) >= 3 && arguments[0] == InstalledPath && arguments[1] == "tunnel" && arguments[2] == "helper"
}

// Uninstall stops the helper and removes it. It runs as root.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("removing the helper needs root")
	}
	stopService()
	if hasSystemd() {
		if _, err := os.Stat(UnitPath); err == nil {
			_ = systemctl("disable", Label+".service")
		}
	}
	retire(InstalledPath)
	for _, path := range []string{UnitPath, InstalledPath, SocketPath, PIDPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if hasSystemd() {
		_ = systemctl("daemon-reload")
	}
	// The group has no other use. One that has gained a member meanwhile is
	// somebody's, and is left.
	if gid, found := lookupGroup(Group); found && groupMembers(gid) == "" {
		if tool := firstTool(groupdelPaths); tool != "" {
			_ = exec.Command(tool, Group).Run()
		} else if tool := firstTool(delgroupPaths); tool != "" {
			_ = exec.Command(tool, Group).Run()
		}
	}
	return nil
}

// Installed reports whether the helper's files are in place.
func Installed() bool {
	_, err := os.Stat(InstalledPath)
	return err == nil
}

// LogOutput is where the helper writes what it does: the service manager's own
// log, and a file, so that it can be read the same way whatever starts the helper.
func LogOutput() io.Writer {
	file, err := os.OpenFile(LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return os.Stderr
	}
	return io.MultiWriter(os.Stderr, file)
}
