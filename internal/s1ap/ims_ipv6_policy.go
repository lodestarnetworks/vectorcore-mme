// Modified for the Lodestar Networks distribution of VectorCore MME.

package s1ap

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	imsIPv6MaxPolicyBytes = 64 * 1024
	imsIPv6MaxCohort      = 2048
)

type imsIPv6Policy struct {
	Version int      `json:"version"`
	Mode    string   `json:"mode"`
	IMSIs   []string `json:"imsis"`
}

func validIMSI(value string) bool {
	return len(value) == 15 && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) == -1
}

func (p imsIPv6Policy) allows(imsi string) bool {
	if !validIMSI(imsi) || p.Version != 1 || len(p.IMSIs) > imsIPv6MaxCohort {
		return false
	}
	switch p.Mode {
	case "hss":
		return len(p.IMSIs) == 0
	case "cohort":
		found := false
		seen := make(map[string]struct{}, len(p.IMSIs))
		for _, member := range p.IMSIs {
			if _, duplicate := seen[member]; duplicate || !validIMSI(member) {
				return false
			}
			seen[member] = struct{}{}
			found = found || member == imsi
		}
		return found
	default:
		return false
	}
}

// Open every path component relative to a trusted directory without allowing
// symlinks or group/world writes. The policy can be replaced atomically while
// the MME runs. Existing PDNs maintain their originally admitted family.
func openIMSPolicy(path string) (*os.File, bool) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, false
	}
	dir, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer func() { _ = syscall.Close(dir) }()
	pieces := strings.Split(path[1:], string(os.PathSeparator))
	for _, name := range pieces[:len(pieces)-1] {
		next, err := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, false
		}
		_ = syscall.Close(dir)
		dir = next
		var st syscall.Stat_t
		if syscall.Fstat(dir, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return nil, false
		}
	}
	fd, err := syscall.Openat(dir, pieces[len(pieces)-1], syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Mode&0022 != 0 || st.Nlink != 1 || st.Size < 1 || st.Size > imsIPv6MaxPolicyBytes {
		_ = syscall.Close(fd)
		return nil, false
	}
	return os.NewFile(uintptr(fd), path), true
}

func parseIMSPolicy(data []byte, imsi string) bool {
	if len(data) > imsIPv6MaxPolicyBytes || !json.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	var policy imsIPv6Policy
	fields := map[string]any{"version": &policy.Version, "mode": &policy.Mode, "imsis": &policy.IMSIs}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		field := fields[key]
		if err != nil || !ok || seen[key] || field == nil || decoder.Decode(field) != nil {
			return false
		}
		seen[key] = true
	}
	return policy.allows(imsi)
}

func imsIPv6PolicyAllows(path, imsi string) bool {
	file, ok := openIMSPolicy(path)
	if !ok {
		return false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, imsIPv6MaxPolicyBytes+1))
	return err == nil && parseIMSPolicy(data, imsi)
}

// PCO container 0x0001 with an empty body is the explicit IPv6 P-CSCF
// discovery request. Validate the full container list to avoid accepting a
// truncated or duplicate request as IPv6 capability.
func requestsIPv6PCSCF(pco []byte) bool {
	if len(pco) < 4 || pco[0] != 0x80 {
		return false
	}
	found := false
	for offset := 1; offset < len(pco); {
		if offset+3 > len(pco) {
			return false
		}
		length := int(pco[offset+2])
		if offset+3+length > len(pco) {
			return false
		}
		if pco[offset] == 0 && pco[offset+1] == 1 {
			if found || length != 0 {
				return false
			}
			found = true
		}
		offset += 3 + length
	}
	return found
}
