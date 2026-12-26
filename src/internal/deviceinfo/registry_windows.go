//go:build windows

package deviceinfo

import (
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// registryString reads one value under HKEY_LOCAL_MACHINE, text or number.
func registryString(path, name string) (string, bool) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer key.Close()
	if text, _, err := key.GetStringValue(name); err == nil {
		return text, true
	}
	if number, _, err := key.GetIntegerValue(name); err == nil {
		return strconv.FormatUint(number, 10), true
	}
	return "", false
}

// systemPowerStatus is the Windows SYSTEM_POWER_STATUS structure.
type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

var getSystemPowerStatus = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus")

// batteryState says whether this machine has a battery: a laptop has one, a
// desktop has none.
func batteryState() (present, known bool) {
	if getSystemPowerStatus.Find() != nil {
		return false, false
	}
	var status systemPowerStatus
	result, _, _ := getSystemPowerStatus.Call(uintptr(unsafe.Pointer(&status)))
	// 255 means the state is not known; 128 means there is no battery.
	if result == 0 || status.BatteryFlag == 255 {
		return false, false
	}
	return status.BatteryFlag&128 == 0, true
}
