package domain

import "testing"

// The managed session is IPv4-only: the fixed exit must be a public
// IPv4 address, and an IPv6 value must never be accepted as a stand-in.
func TestValidateExpectedProxyIPv4RejectsIPv6(t *testing.T) {
	for _, value := range []string{
		"::1",
		"2001:db8::1",
		"::ffff:192.0.2.1",
		"fe80::1",
		"",
		"not-an-ip",
	} {
		if err := ValidateExpectedProxyIPv4(value); err == nil {
			t.Fatalf("ValidateExpectedProxyIPv4(%q) succeeded, want rejection", value)
		}
	}
	if err := ValidateExpectedProxyIPv4("203.0.113.9"); err == nil {
		// 203.0.113.0/24 is documentation space and must also be rejected.
		t.Fatal("documentation IPv4 range accepted")
	}
}

func TestValidateProfileRejectsIPv6ProxyHost(t *testing.T) {
	profile := ProxyProfile{Name: "fixture", Protocol: "http", Host: "2001:db8::1", Port: 10808}
	if err := ValidateProfile(profile); err == nil {
		t.Fatal("IPv6 proxy host accepted")
	}
	profile.Host = "192.0.2.1"
	if err := ValidateProfile(profile); err != nil {
		t.Fatalf("IPv4 proxy host rejected: %v", err)
	}
}
