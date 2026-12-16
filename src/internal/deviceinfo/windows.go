package deviceinfo

import (
	"strconv"
	"strings"
)

// Where Windows keeps its own description of the machine, under
// HKEY_LOCAL_MACHINE.
const (
	registryWindowsVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	registryFirmware       = `HARDWARE\DESCRIPTION\System\BIOS`
	registryProcessor      = `HARDWARE\DESCRIPTION\System\CentralProcessor\0`
	registryComputerName   = `SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName`
)

// readWindows fills in a Windows machine's details from the registry.
func (s system) readWindows(details *Details) {
	value := func(key, name string) string {
		read, _ := s.registry(key, name)
		return strings.TrimSpace(read)
	}
	details.OS = "Windows"
	product := value(registryWindowsVersion, "ProductName")
	details.OSVersion = windowsVersion(
		product,
		value(registryWindowsVersion, "DisplayVersion"),
		value(registryWindowsVersion, "CurrentBuildNumber"),
		value(registryWindowsVersion, "UBR"),
	)
	details.Name = value(registryComputerName, "ComputerName")
	maker, model := value(registryFirmware, "SystemManufacturer"), value(registryFirmware, "SystemProductName")
	details.Model = modelName(maker, model)
	details.Chip = value(registryProcessor, "ProcessorNameString")

	switch {
	case looksVirtual(maker, model):
		details.Kind = KindVM
	case strings.Contains(product, "Server"):
		details.Kind = KindServer
	default:
		if present, known := s.battery(); known {
			details.Kind = KindDesktop
			if present {
				details.Kind = KindLaptop
			}
		}
	}
}

// windowsVersion writes the edition and version as people know them, such
// as "11 Pro 23H2 (build 22631.4460)". Windows 11 still calls itself
// Windows 10 in the registry; its build number says which it is.
func windowsVersion(product, display, build, revision string) string {
	edition := strings.TrimSpace(strings.TrimPrefix(product, "Windows"))
	if number, err := strconv.Atoi(build); err == nil && number >= 22000 && strings.HasPrefix(edition, "10 ") {
		edition = "11 " + strings.TrimPrefix(edition, "10 ")
	}
	parts := []string{}
	if edition != "" {
		parts = append(parts, edition)
	}
	if display != "" {
		parts = append(parts, display)
	}
	if build != "" {
		if revision != "" {
			build += "." + revision
		}
		parts = append(parts, "(build "+build+")")
	}
	return strings.Join(parts, " ")
}
