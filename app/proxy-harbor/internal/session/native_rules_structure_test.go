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

func TestTakeoverExitProbeSchedule(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	for _, fragment := range []string{
		"#define EXIT_INTERVAL_MS 5000", "#define LEGACY_EXIT_INTERVAL_MS 10000",
		"current_user ? EXIT_INTERVAL_MS : LEGACY_EXIT_INTERVAL_MS",
		"exit_snapshot().last_check + interval", ": started + interval",
		"#define EXIT_ATTEMPT_MS 5000", "#define EXIT_RETRY_MS 4000",
		"? GetTickCount64() + EXIT_RETRY_MS", "#define EXIT_MAX_AGE_MS 60000",
		"#define EXIT_FAILURE_LIMIT 3", "current_user && !initial && !success && both_endpoints_failed(report)",
	} {
		requireContains(t, guardian, fragment, "normal cadence must stay independent of timeout and failure policy")
	}
}

func TestGuardianCoversComponentImages(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	for _, needle := range []string{
		"INITIAL_COMPONENTS 128u",
		"reserve_component()",
		"find_component(",
		"index_component(",
		"verify_component(",
		"MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH",
		"image_rule_key",
		"components[index].app_id",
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
	requireContains(t, guardian, "for (unsigned r = BASE_RULES; !error && r < rule_limit(); ++r)",
		"emergency block must be installed for component images")
}

func TestRetiredComponentRecovery(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	for _, fragment := range []string{
		"current_user && (error == ERROR_PATH_NOT_FOUND || error == ERROR_FILE_NOT_FOUND)",
		"retired_component_id(entry->path, &entry->app_id)",
		"BOOL match = owned(filter, slot, r);",
		"if (!owned(f, slot, r))",
	} {
		requireContains(t, guardian, fragment, "missing components must retain their slot and identity checks")
	}
	check := strings.Index(guardian, "error_code = verify_retired_components();")
	remove := strings.Index(guardian, "error_code = SystemDNSRemove(&dns_guard);")
	if check < 0 || remove <= check {
		t.Fatal("reconstructed identities must be verified before DNS cleanup")
	}
	if strings.Count(guardian, "retired_component_id(") != 2 {
		t.Fatal("retired image fallback must remain confined to journal loading")
	}
}

func TestCoworkServiceLifecycle(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	service := nativeSource(t, "cowork.h")
	for _, needle := range []string{
		"image - image_count != cowork_index", "cowork_finish(TRUE)", "cowork_finish(FALSE)",
		"cowork_stop_error", "cowork-service.json", "cowork_residual(cowork_path)",
	} {
		requireContains(t, guardian, needle, "confirm service cleanup and preserve old recovery records")
	}
	for _, forbidden := range []string{"cowork_watch(", "cover_child(cowork_path", "SYNCHRONIZE"} {
		if (forbidden != "SYNCHRONIZE" && strings.Contains(guardian, forbidden)) || strings.Contains(service, forbidden) {
			t.Fatalf("Cowork must not gate launch or require process synchronization rights: %s", forbidden)
		}
	}
	for _, needle := range []string{
		"CoworkVMService", "SERVICE_WIN32_OWN_PROCESS", "SERVICE_PKG_SERVICE", "QueryServiceStatusEx",
		"QueryFullProcessImageNameW", "check.pid != result->pid", "SERVICE_CONTROL_STOP",
		"error != ERROR_ACCESS_DENIED", "QueryServiceConfigW", "cowork_snapshot(expected, result->pid)",
		"check.runtime_type != result->runtime_type", "cowork_command_matches",
	} {
		requireContains(t, service, needle, "check service and live process before requesting stop")
	}
	for _, api := range []string{"ChangeServiceConfig", "DeleteService", "TerminateProcess", "StartService"} {
		if strings.Contains(service, api) {
			t.Fatalf("Cowork cleanup must only request a normal service stop: %s", api)
		}
	}
}

func TestCoworkUsesInstalledFileIdentity(t *testing.T) {
	service := nativeSource(t, "cowork.h")
	msix := nativeSource(t, "claude_msix.c")
	for _, needle := range []string{
		"ClaudeMSIXSameInstalledImage(path, expected)", "live_file_id",
		"cowork_process(process, expected, &by_id)", "cowork_process(process, expected, NULL)",
		"cowork_matches(image, expected)",
	} {
		requireContains(t, service, needle, "use the same MSIX identity for service stop, configuration and residual checks")
	}
	for _, needle := range []string{"FileIdInfo", "a.VolumeSerialNumber == b.VolumeSerialNumber", "!memcmp(&a.FileId, &b.FileId"} {
		requireContains(t, msix, needle, "a redirected package path must identify the same volume and file")
	}
}

func TestTakeoverTerminalFaultsAndRecoveryGate(t *testing.T) {
	guardian := nativeSource(t, "guardian.c")
	for _, needle := range []string{
		`force_stop_locked("exit_mismatch")`, `force_stop_locked("exit_unverified")`,
		"TerminateJobObject(armed_job, 1)", "armed_job = takeover.job",
		`force_takeover_stop("blocking_not_confirmed")`, `force_takeover_stop("component_block_unconfirmed")`,
		"emergency ? check_block_rules(FALSE) : apply_takeover_block()",
		"!exit_health.forced_stop && verified_generation == probe_generation",
		"*deferred = network_change(proxy_pid)", "stop_requested() || !probe_confirmed()",
	} {
		requireContains(t, guardian, needle, "terminal faults must prevent automatic resume of the managed Job")
	}
}

func TestJobSupervisionWithoutDebugger(t *testing.T) {
	worker := nativeSource(t, "claude_takeover.c")
	guardian := nativeSource(t, "guardian.c")
	for _, api := range []string{"DEBUG_PROCESS", "DEBUG_ONLY_THIS_PROCESS", "DebugActiveProcess", "WaitForDebugEvent", "ContinueDebugEvent", "request_coverage"} {
		if strings.Contains(worker, api) || strings.Contains(guardian, api) {
			t.Fatalf("child startup must remain independent of debugger or approval events: %s", api)
		}
	}
	for _, needle := range []string{
		"JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", "AssignProcessToJobObject", "JobObjectAssociateCompletionPortInformation",
		"JOB_OBJECT_MSG_NEW_PROCESS", "JobObjectBasicProcessIdList", "IsProcessInJob(process, state->job",
		"job_members(state)", "JOB_INITIAL_MEMBERS", "if (count == needed)", "state->member_retries",
		"same_user_session(state, process)", "WaitForSingleObject(process, 50) == WAIT_OBJECT_0",
	} {
		requireContains(t, worker, needle, "use Job notifications and verify live members")
	}
	for _, needle := range []string{"takeover.job_changed", "component_scan_due = 0", "component_scan_due = GetTickCount64() +", "ClaudeTakeoverScan(&takeover, directory, cover_child)"} {
		requireContains(t, guardian, needle, "trigger scans on notification and independently on a timer")
	}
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
