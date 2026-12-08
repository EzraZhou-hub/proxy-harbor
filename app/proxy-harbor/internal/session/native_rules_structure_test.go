package session

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// These tests pin the structure of the native WFP rule set, mirroring the
// condition-structure checks used for earlier releases. They read the
// native sources from the repository checkout; in a packaged tree without
// the native sources they skip instead of failing.

func nativeSource(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("cannot locate test source")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "native", "session", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("native source %s not available: %v", name, err)
	}
	return string(data)
}

func requireContains(t *testing.T, source, needle, why string) {
	t.Helper()
	if !strings.Contains(source, needle) {
		t.Fatalf("native source is missing %q (%s)", needle, why)
	}
}

func TestGuardianCoversComponentImages(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	for _, needle := range []string{
		"MAX_COMPONENTS 128",
		"image_rule_key",
		"component_app_ids",
		"filter_app_id",
		"scan_components",
		"add_component",
		"install_component_slot",
		"component-rules.txt",
		"component_coverage_failed",
	} {
		requireContains(t, guardian, needle, "child-process WFP coverage must stay wired into the guardian")
	}
	// Component filters are built by the same make_filter as the root
	// image, so the IPv6 connect rule (rule 3) and the IPv6
	// receive-accept rule (rule 5) apply to children unchanged.
	requireContains(t, guardian, "rule == 3 || rule == 5 || rule == 7",
		"IPv6 layers must be selected for component slots as well")
	requireContains(t, guardian, "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
		"IPv6 outbound block must exist")
	requireContains(t, guardian, "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
		"IPv6 inbound block must exist")
	// Only the loopback IPv6 addresses may be exempted, and only on the
	// non-emergency connect rule; the mapped exception must be the
	// loopback mapping, never a general IPv4-mapped exemption.
	requireContains(t, guardian, "mapped_loopback_v6",
		"::ffff:127.0.0.1 loopback exception must stay explicit")
	requireContains(t, guardian, "0, 0, 0xff, 0xff, 0x7f, 0, 0, 1",
		"mapped loopback exception must be exactly ::ffff:127.0.0.1")
	// Emergency coverage must reach component slots too, so the
	// loopback exception disappears for children when the session is
	// being torn down after a fault.
	requireContains(t, guardian, "install_component_slot(i, TRUE)",
		"emergency block must be installed for component images")
}

func TestSystemDNSGuardCoversDirectEgressPorts(t *testing.T) {
	header := nativeSource(t, "system_dns.h")
	source := nativeSource(t, "system_dns.c")
	requireContains(t, header, "SYSTEM_DNS_PORT_COUNT 6", "DNS guard port table size")
	requireContains(t, header, "SYSTEM_DNS_RULES (SYSTEM_DNS_PORT_COUNT * 2 + SYSTEM_DNS_SERVICE_RULES)",
		"every blocked port needs an IPv4 and an IPv6 rule plus the service rules")
	// 53 traditional DNS, 853 DoT, 5353 mDNS, 5355 LLMNR, 137 NetBIOS
	// name service, 3544 Teredo (IPv6 tunnelling over UDP).
	requireContains(t, source, "53, 853, 5353, 5355, 137, 3544",
		"direct DNS and tunnelling egress ports must all be blocked")
	requireContains(t, source, "system_dns_ports[port_index / 2]",
		"port rules must be generated from the shared port table for both stacks")
	requireContains(t, source, "SYSTEM_DNS_SERVICE_FIRST 4",
		"persistent Dnscache filter keys must match those used by earlier releases")
}

func TestLocalV2rayNRequiresTUNWithoutOwningProxy(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	requireContains(t, guardian, `BOOL takeover_local_proxy = !wcscmp(lines[0], L"PH8")`,
		"current-user v2rayN requests need their own protocol for recovery")
	requireContains(t, guardian, "takeover_local_proxy && !current_user",
		"the new protocol must be limited to current-user takeover")
	requireContains(t, guardian, "require_tun = isolated_local_proxy || takeover_local_proxy",
		"local v2rayN sessions must verify the TUN route")
	requireContains(t, guardian, "dedicated_proxy ? PROCESS_SET_QUOTA | PROCESS_TERMINATE : 0",
		"the external v2rayN core must never be owned by the session")
	requireContains(t, guardian, "dedicated_proxy ? stop_proxy() : 0",
		"shutdown must leave the external v2rayN core running")
}
