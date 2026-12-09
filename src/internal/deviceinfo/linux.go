package deviceinfo

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// maxSystemFile bounds what is read from one file under /etc, /sys or /proc.
const maxSystemFile = 256 << 10

// The firmware's description of the machine. Only these files are read:
// the serial numbers and the UUID that sit beside them never are.
const (
	dmiVendor         = "sys/class/dmi/id/sys_vendor"
	dmiProductName    = "sys/class/dmi/id/product_name"
	dmiProductVersion = "sys/class/dmi/id/product_version"
	dmiChassisType    = "sys/class/dmi/id/chassis_type"
)

// read returns the trimmed contents of a file under the system's root, or
// empty when it cannot be read.
func (s system) read(relative string) string {
	file, err := os.Open(filepath.Join(s.root, filepath.FromSlash(relative)))
	if err != nil {
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSystemFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(bytes.ReplaceAll(data, []byte{0}, []byte{' '})))
}

func (s system) exists(relative string) bool {
	_, err := os.Stat(filepath.Join(s.root, filepath.FromSlash(relative)))
	return err == nil
}

// readLinux fills in a Linux machine's details from /etc/os-release, the
// firmware's description under /sys/class/dmi/id, and /proc.
func (s system) readLinux(details *Details) {
	release := parseOSRelease(s.read("etc/os-release"))
	if len(release) == 0 {
		release = parseOSRelease(s.read("usr/lib/os-release"))
	}
	details.OS = release["NAME"]
	if details.OS == "" {
		details.OS = "Linux"
	}
	for _, key := range []string{"VERSION_ID", "VERSION", "BUILD_ID"} {
		if release[key] != "" {
			details.OSVersion = release[key]
			break
		}
	}
	if details.OSVersion == "" {
		details.OSVersion = s.read("proc/sys/kernel/osrelease")
	}

	vendor, product := s.read(dmiVendor), s.read(dmiProductName)
	// Lenovo puts a type number in the product name and the name people know
	// in the version.
	if strings.EqualFold(makerName(vendor), "Lenovo") {
		if friendly := firmwareValue(s.read(dmiProductVersion)); friendly != "" {
			product = friendly
		}
	}
	details.Model = modelName(vendor, product)
	if details.Model == "" {
		// Boards without firmware tables, such as a Raspberry Pi, name
		// themselves in the device tree.
		details.Model = firmwareValue(s.read("proc/device-tree/model"))
	}
	details.Chip = parseCPUModel(s.read("proc/cpuinfo"))
	details.Container = s.inContainer()
	details.Kind = linuxKind(s.read(dmiChassisType), vendor, product, s.read("proc/sys/kernel/osrelease"))
}

// parseOSRelease reads the KEY=value lines of an os-release file.
func parseOSRelease(content string) map[string]string {
	values := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = unquoteOSRelease(strings.TrimSpace(value))
	}
	return values
}

// unquoteOSRelease removes the shell quoting os-release values may carry.
func unquoteOSRelease(value string) string {
	if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
		return value[1 : len(value)-1]
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		var unquoted strings.Builder
		inner := value[1 : len(value)-1]
		for index := 0; index < len(inner); index++ {
			if inner[index] == '\\' && index+1 < len(inner) && strings.IndexByte("\\\"$`", inner[index+1]) >= 0 {
				index++
			}
			unquoted.WriteByte(inner[index])
		}
		return unquoted.String()
	}
	return value
}

// parseCPUModel returns the processor's name from /proc/cpuinfo: the first
// "model name", or what ARM and other kernels print in its place.
func parseCPUModel(content string) string {
	fallback := ""
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64<<10), maxSystemFile)
	for scanner.Scan() {
		key, value, found := strings.Cut(scanner.Text(), ":")
		if !found {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "model name":
			return value
		case "hardware", "cpu model", "cpu", "model":
			if fallback == "" {
				fallback = value
			}
		}
	}
	return fallback
}

// inContainer recognises the container runtimes that mark what they run.
func (s system) inContainer() bool {
	if s.exists(".dockerenv") || s.exists("run/.containerenv") {
		return true
	}
	if s.env("container") != "" || s.env("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	groups := s.read("proc/1/cgroup")
	for _, marker := range []string{"docker", "kubepods", "containerd", "libpod", "lxc", "crio", "garden"} {
		if strings.Contains(groups, marker) {
			return true
		}
	}
	return false
}

// linuxKind reads the kind of machine from the firmware's chassis type, its
// maker and product names, and the kernel's own name.
func linuxKind(chassisType, vendor, product, kernelRelease string) string {
	if looksVirtual(vendor, product) || strings.Contains(strings.ToLower(kernelRelease), "microsoft") {
		return KindVM
	}
	chassis, err := strconv.Atoi(strings.TrimSpace(chassisType))
	if err != nil {
		return KindUnknown
	}
	switch chassis {
	case 8, 9, 10, 11, 14, 30, 31, 32:
		// Portable, laptop, notebook, hand held, sub notebook, tablet,
		// convertible, detachable.
		return KindLaptop
	case 3, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36:
		// Desktop, low profile desktop, pizza box, mini tower, tower, all in
		// one, space-saving, lunch box, sealed-case PC, mini PC, stick PC.
		return KindDesktop
	case 17, 23, 25, 28, 29:
		// Main server chassis, rack mount, multi-system, blade, blade enclosure.
		return KindServer
	}
	return KindUnknown
}
