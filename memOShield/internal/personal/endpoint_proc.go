package personal

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type processView struct {
	Items      []Observation
	Owners     map[string]string // socket inode -> executable; available only for this UID
	Incomplete bool
}

func scanProcesses(root string, uid int) (processView, error) {
	out := processView{Items: []Observation{}, Owners: map[string]string{}}
	entries, err := os.ReadDir(root)
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil || !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		info, err := os.Stat(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return out, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return out, fmt.Errorf("process UID unavailable")
		}
		if int(stat.Uid) != uid {
			continue
		}
		// PID start time guards socket ownership against PID reuse during collection.
		before, _, err := boundedFile(filepath.Join(dir, "stat"), 64<<10)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			out.Incomplete = true
			continue
		}
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			out.Incomplete = true
			continue
		}
		fds, err := os.ReadDir(filepath.Join(dir, "fd"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			out.Incomplete = true
			continue
		}
		owners := []string{}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				out.Incomplete = true
				continue
			}
			if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
				owners = append(owners, strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"))
			}
		}
		after, _, err := boundedFile(filepath.Join(dir, "stat"), 64<<10)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			out.Incomplete = true
			continue
		}
		start, err := processStart(string(before))
		if err != nil {
			return out, err
		}
		end, err := processStart(string(after))
		if err != nil {
			return out, err
		}
		if start != end {
			continue
		}
		for _, inode := range owners {
			if prior, exists := out.Owners[inode]; !exists || exe < prior {
				out.Owners[inode] = exe
			}
		}
		if seen[exe] {
			continue
		}
		seen[exe] = true
		reason, level := "Bu kullanıcıya ait çalışan yürütülebilir dosya; ilk kez görülmesi zararlı olduğu anlamına gelmez.", "info"
		if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") || strings.HasPrefix(exe, "/dev/shm/") {
			reason = "Geçici dizinden çalışan program; kaynağını inceleyin. Tek başına zararlı yazılım kanıtı değildir."
			level = "medium"
		}
		if strings.HasSuffix(exe, " (deleted)") {
			reason = "Çalışan programın dosyası silinmiş; yazılım güncellemeleri de buna neden olabilir."
			level = "medium"
		}
		out.Items = append(out.Items, Observation{ID: strconv.Itoa(uid) + ":" + exe, Label: exe, Values: map[string]string{"executable": exe, "uid": strconv.Itoa(uid)}, Reason: reason, Severity: level})
		if len(out.Items) > 10000 {
			return out, fmt.Errorf("process inventory exceeds limit")
		}
	}
	return out, nil
}
func processStart(stat string) (string, error) {
	end := strings.LastIndex(stat, ")")
	if end < 0 {
		return "", fmt.Errorf("invalid process stat")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return "", fmt.Errorf("truncated process stat")
	}
	return fields[19], nil
}

type observedSocket struct {
	Protocol, State, UID, Inode string
	Local, Remote               netip.AddrPort
}

func procAddress(raw string) (netip.AddrPort, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return netip.AddrPort{}, fmt.Errorf("invalid socket address")
	}
	bytes, err := hex.DecodeString(parts[0])
	if err != nil || (len(bytes) != 4 && len(bytes) != 16) {
		return netip.AddrPort{}, fmt.Errorf("invalid socket IP")
	}
	// /proc/net presents each 32-bit address word in native byte order.
	for offset := 0; offset < len(bytes); offset += 4 {
		word := binary.NativeEndian.Uint32(bytes[offset : offset+4])
		binary.BigEndian.PutUint32(bytes[offset:offset+4], word)
	}
	addr, ok := netip.AddrFromSlice(bytes)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("invalid address length")
	}
	port, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}
func parseProcNet(data []byte, protocol string) ([]observedSocket, error) {
	out := []observedSocket{}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "local_address") {
		return nil, fmt.Errorf("missing proc net header")
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return nil, fmt.Errorf("truncated socket row")
		}
		local, err := procAddress(fields[1])
		if err != nil {
			return nil, err
		}
		remote, err := procAddress(fields[2])
		if err != nil {
			return nil, err
		}
		if _, err := strconv.ParseUint(fields[7], 10, 32); err != nil {
			return nil, err
		}
		out = append(out, observedSocket{protocol, fields[3], fields[7], fields[9], local, remote})
		if len(out) > 10000 {
			return nil, fmt.Errorf("socket inventory exceeds limit")
		}
	}
	return out, scanner.Err()
}
func scanNetwork(root string, processes processView, uid int) (listeners, connections []Observation, err error) {
	listeners = []Observation{}
	connections = []Observation{}
	seenListen := map[string]bool{}
	seenConnect := map[string]bool{}
	for _, protocol := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, _, readErr := boundedFile(filepath.Join(root, "net", protocol), 8<<20)
		if readErr != nil {
			return nil, nil, readErr
		}
		sockets, parseErr := parseProcNet(data, protocol)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		for _, socket := range sockets {
			isUDP := strings.HasPrefix(protocol, "udp")
			if (!isUDP && socket.State == "0A") || (isUDP && socket.Remote.Port() == 0 && socket.Remote.Addr().IsUnspecified()) {
				id := protocol + ":" + socket.Local.String() + ":" + socket.UID
				if !seenListen[id] {
					reason := "Yeni dinleme noktası; tek başına saldırı kanıtı değildir. UDP kaydı bağlı olmayan bir yerel sokettir."
					level := "low"
					if !socket.Local.Addr().IsLoopback() {
						reason += " Loopback dışındaki bir adrese bağlı; erişilebilirlik firewall ve yönlendirmeye bağlıdır."
						level = "medium"
					}
					listeners = append(listeners, Observation{ID: id, Label: protocol + " " + socket.Local.String(), Values: map[string]string{"protocol": protocol, "local": socket.Local.String(), "uid": socket.UID}, Reason: reason, Severity: level})
					seenListen[id] = true
				}
			}
			if socket.UID != strconv.Itoa(uid) || socket.Remote.Port() == 0 || socket.Remote.Addr().IsUnspecified() || (!isUDP && socket.State != "01") {
				continue
			}
			program := processes.Owners[socket.Inode]
			if program == "" {
				program = "Süreç bilgisi erişilemiyor"
			}
			id := protocol + ":" + program + ":" + socket.Remote.String()
			if !seenConnect[id] {
				connections = append(connections, Observation{ID: id, Label: program + " → " + socket.Remote.String(), Values: map[string]string{"protocol": protocol, "remote": socket.Remote.String(), "executable": program, "uid": socket.UID}, Reason: "Bu kullanıcıya ait uzak uç bağlantısı. Anlık soket verisi bağlantıyı kimin başlattığını veya programın güvenilirliğini kanıtlamaz.", Severity: "info"})
				seenConnect[id] = true
			}
		}
	}
	return listeners, connections, nil
}
