//go:build windows

package profiles

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"golang.org/x/sys/windows/registry"
	regparser "www.velocidex.com/golang/regparser"
)

const maxHiveSize = 512 * 1024 * 1024
const maxValueSize = 64 * 1024
const maxHiveEntriesPerKey = 10000

type Value struct {
	Name   string
	String string
}

// Hive reads a loaded HKU hive through read-only Windows APIs or parses an
// offline NTUSER.DAT directly. No RegLoadKey or write API is used.
type Hive struct {
	profile core.UserProfile
	file    *os.File
	parsed  *regparser.Registry
}

func OpenHive(profile core.UserProfile) (h *Hive, err error) {
	defer func() {
		if failure := recover(); failure != nil {
			if h != nil && h.file != nil {
				h.file.Close()
			}
			h = nil
			err = fmt.Errorf("invalid hive structure: %v", failure)
		}
	}()
	h = &Hive{profile: profile}
	if profile.HiveLoaded {
		key, openErr := registry.OpenKey(registry.USERS, profile.SID, registry.QUERY_VALUE)
		if openErr != nil {
			return nil, openErr
		}
		key.Close()
		return h, nil
	}
	if profile.HivePath == "" {
		return nil, errors.New("NTUSER.DAT path unavailable")
	}
	if err := pathguard.Check(profile.HivePath); err != nil {
		return nil, err
	}
	h.file, err = os.Open(profile.HivePath)
	if err != nil {
		return nil, err
	}
	st, err := h.file.Stat()
	if err != nil || st.Size() < 4096 || st.Size() > maxHiveSize {
		h.file.Close()
		return nil, fmt.Errorf("NTUSER.DAT size invalid or unavailable: %v", err)
	}
	h.parsed, err = regparser.NewRegistry(h.file)
	if err == nil {
		_, err = h.openKey("")
	}
	if err != nil {
		h.file.Close()
		return nil, err
	}
	return h, nil
}

// SID is the security identifier of the profile that owns this hive.
func (h *Hive) SID() string { return h.profile.SID }

// OfflinePath is the NTUSER.DAT file parsed offline, or "" when the hive was
// read live under HKEY_USERS.
func (h *Hive) OfflinePath() string {
	if h.profile.HiveLoaded {
		return ""
	}
	return h.profile.HivePath
}

func (h *Hive) Close() error {
	if h.file != nil {
		return h.file.Close()
	}
	return nil
}

func (h *Hive) Values(path string) (values []Value, err error) {
	defer func() {
		if failure := recover(); failure != nil {
			values = nil
			err = fmt.Errorf("invalid hive key %q: %v", path, failure)
		}
	}()
	if h.parsed == nil {
		key, openErr := registry.OpenKey(registry.USERS, h.profile.SID+`\`+path, registry.QUERY_VALUE)
		if errors.Is(openErr, registry.ErrNotExist) {
			return nil, nil
		}
		if openErr != nil {
			return nil, openErr
		}
		defer key.Close()
		names, readErr := key.ReadValueNames(-1)
		if readErr != nil {
			return nil, readErr
		}
		for _, name := range names {
			value, _, readErr := key.GetStringValue(name)
			if readErr == registry.ErrUnexpectedType {
				values = append(values, Value{Name: name})
				continue
			}
			if readErr != nil {
				return values, readErr
			}
			values = append(values, Value{Name: name, String: value})
		}
		return values, nil
	}
	node, err := h.openKey(path)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, nil
	}
	if node.ValueList().Count() > maxHiveEntriesPerKey {
		return nil, fmt.Errorf("hive key value count exceeds limit")
	}
	for _, value := range node.Values() {
		if value == nil {
			return values, errors.New("invalid hive value")
		}
		item := Value{Name: value.ValueName()}
		if value.DataSize() > maxValueSize {
			return values, fmt.Errorf("hive value %q exceeds %d bytes", item.Name, maxValueSize)
		}
		if data := value.ValueData(); data != nil {
			if data.Error != nil {
				return values, data.Error
			}
			item.String = strings.TrimRight(data.String, "\x00")
		}
		values = append(values, item)
	}
	return values, nil
}

func (h *Hive) ValueNames(path string) (names []string, err error) {
	defer func() {
		if failure := recover(); failure != nil {
			names = nil
			err = fmt.Errorf("invalid hive key %q: %v", path, failure)
		}
	}()
	if h.parsed == nil {
		key, openErr := registry.OpenKey(registry.USERS, h.profile.SID+`\`+path, registry.QUERY_VALUE)
		if errors.Is(openErr, registry.ErrNotExist) {
			return nil, nil
		}
		if openErr != nil {
			return nil, openErr
		}
		defer key.Close()
		return key.ReadValueNames(-1)
	}
	node, err := h.openKey(path)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, nil
	}
	if node.ValueList().Count() > maxHiveEntriesPerKey {
		return nil, fmt.Errorf("hive key value count exceeds limit")
	}
	for _, value := range node.Values() {
		if value == nil {
			return nil, errors.New("invalid hive value")
		}
		names = append(names, value.ValueName())
	}
	return names, nil
}

func (h *Hive) Subkeys(path string) (names []string, err error) {
	defer func() {
		if failure := recover(); failure != nil {
			names = nil
			err = fmt.Errorf("invalid hive key %q: %v", path, failure)
		}
	}()
	if h.parsed == nil {
		key, openErr := registry.OpenKey(registry.USERS, h.profile.SID+`\`+path, registry.ENUMERATE_SUB_KEYS)
		if errors.Is(openErr, registry.ErrNotExist) {
			return nil, nil
		}
		if openErr != nil {
			return nil, openErr
		}
		defer key.Close()
		return key.ReadSubKeyNames(-1)
	}
	node, err := h.openKey(path)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, nil
	}
	if node.SubKeyCounts()[0] > maxHiveEntriesPerKey {
		return nil, fmt.Errorf("hive subkey count exceeds limit")
	}
	for _, key := range node.Subkeys() {
		if key == nil {
			return nil, errors.New("invalid hive subkey")
		}
		names = append(names, key.Name())
	}
	return names, nil
}

func (h *Hive) openKey(path string) (*regparser.CM_KEY_NODE, error) {
	root := h.parsed.Profile.HCELL(h.parsed.Reader, 4096+int64(h.parsed.BaseBlock.RootCell())).KeyNode()
	if root == nil {
		return nil, errors.New("NTUSER.DAT root key unavailable")
	}
	node := root
	for _, component := range regparser.SplitComponents(path) {
		if component == "" {
			continue
		}
		if node.SubKeyCounts()[0] > maxHiveEntriesPerKey {
			return nil, errors.New("hive subkey count exceeds limit")
		}
		found := false
		for _, child := range node.Subkeys() {
			if child != nil && strings.EqualFold(child.Name(), component) {
				node, found = child, true
				break
			}
		}
		if !found {
			return nil, nil
		}
	}
	return node, nil
}
