package deviceinfo

import (
	"context"
	"encoding/json"
	"strings"
)

// systemProfilerPath is the Mac's own hardware report tool, by its full
// path, so nothing on PATH can stand in for it.
const systemProfilerPath = "/usr/sbin/system_profiler"

// macReport is the two values read from the hardware report. The report
// holds more, a serial number and a hardware UUID among it; only the fields
// named here are ever decoded, so nothing else leaves the tool's output.
type macReport struct {
	Hardware []struct {
		// MachineName is the model's name, "MacBook Pro".
		MachineName string `json:"machine_name"`
	} `json:"SPHardwareDataType"`
	Software []struct {
		// LocalHostName is the computer name, as set in System Settings.
		LocalHostName string `json:"local_host_name"`
	} `json:"SPSoftwareDataType"`
}

// readMac fills in a Mac's details: the model id, chip and macOS version
// from the kernel, the computer name and model name from one run of the
// hardware report tool.
func (s system) readMac(details *Details) {
	details.OS = "macOS"
	if version, ok := s.sysctl("kern.osproductversion"); ok {
		details.OSVersion = version
	}
	if model, ok := s.sysctl("hw.model"); ok {
		details.ModelID = model
	}
	if chip, ok := s.sysctl("machdep.cpu.brand_string"); ok {
		details.Chip = chip
	}
	name, model := s.macNames()
	details.Name, details.Model = name, model
	details.Kind = macKind(model, details.ModelID, s.sysctlFlag("kern.hv_vmm_present"))
}

// macNames returns the computer name and the model name. Either is empty
// when the tool is missing, slow or prints something else.
func (s system) macNames() (computer, model string) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	output, err := s.run(ctx, systemProfilerPath, "SPHardwareDataType", "SPSoftwareDataType", "-json")
	if err != nil {
		return "", ""
	}
	return parseMacReport(output)
}

func parseMacReport(output []byte) (computer, model string) {
	var report macReport
	if json.Unmarshal(output, &report) != nil {
		return "", ""
	}
	if len(report.Software) > 0 {
		computer = strings.TrimSpace(report.Software[0].LocalHostName)
	}
	if len(report.Hardware) > 0 {
		model = strings.TrimSpace(report.Hardware[0].MachineName)
	}
	return computer, model
}

// macKind tells a laptop from a desktop by the model's name: every portable
// Mac is a MacBook. Older model ids say it too ("MacBookPro16,1").
func macKind(model, modelID string, virtual bool) string {
	switch {
	case virtual:
		return KindVM
	case strings.Contains(model, "MacBook") || strings.HasPrefix(modelID, "MacBook"):
		return KindLaptop
	case model != "":
		return KindDesktop
	case strings.HasPrefix(modelID, "iMac"), strings.HasPrefix(modelID, "Macmini"), strings.HasPrefix(modelID, "MacPro"):
		return KindDesktop
	}
	return KindUnknown
}
