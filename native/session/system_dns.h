#pragma once
#include <windows.h>
#include <fwpmu.h>

// Port rules come in IPv4/IPv6 pairs, one pair per entry in
// system_dns_ports (system_dns.c): traditional DNS, DNS-over-TLS, mDNS,
// LLMNR, NetBIOS name service and Teredo. The last two rules bind the
// Dnscache service identity itself on every port. Blocking the port on
// both stacks is what keeps a managed child from resolving directly when
// it bypasses the Dnscache service; the service rules alone cannot do
// that, because the shared service answers on behalf of any caller.
#define SYSTEM_DNS_PORT_COUNT 6
#define SYSTEM_DNS_SERVICE_RULES 2
#define SYSTEM_DNS_RULES (SYSTEM_DNS_PORT_COUNT * 2 + SYSTEM_DNS_SERVICE_RULES)
typedef struct {
    HANDLE engine;
    GUID session;
    FWP_BYTE_BLOB *service_app;
    PSECURITY_DESCRIPTOR descriptor;
    FWP_BYTE_BLOB security;
    unsigned count;
    BOOL persistent;
} SYSTEM_DNS_GUARD;

DWORD SystemDNSOpen(SYSTEM_DNS_GUARD *guard, HANDLE engine, const GUID *session,
                    BOOL persistent);
DWORD SystemDNSInstall(SYSTEM_DNS_GUARD *guard);
DWORD SystemDNSVerify(SYSTEM_DNS_GUARD *guard);
DWORD SystemDNSRemove(SYSTEM_DNS_GUARD *guard);
void SystemDNSClose(SYSTEM_DNS_GUARD *guard);
