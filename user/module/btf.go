package module

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"stackplz/assets"

	"github.com/cilium/ebpf/btf"
)

// LoadExternalBTF loads a detached BTF spec from an absolute path on the device
// or from an embedded asset name (relative, e.g. "kebab-419_min.btf").
// Returns (nil, nil) when name is empty, preserving the existing 4.x behavior.
func LoadExternalBTF(name string) (*btf.Spec, error) {
	if name == "" {
		return nil, nil
	}
	var data []byte
	var err error
	if filepath.IsAbs(name) {
		data, err = os.ReadFile(name)
	} else {
		data, err = assets.Asset("user/assets/" + name)
	}
	if err != nil {
		return nil, fmt.Errorf("read external BTF %q: %v", name, err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse external BTF %q: %v", name, err)
	}
	return spec, nil
}
