package helper

// wireGuard is what the helper uses of its WireGuard device.
type wireGuard interface {
	IpcSet(config string) error
	Close()
}
