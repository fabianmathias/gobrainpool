package x509

import "testing"

// Regression test for the Go 1.26.5 name-constraint fix. A map keyed only by
// the mailbox local part loses one of these exclusions and can allow a leaf
// that the CA explicitly excluded.
func TestEmailConstraintsMultipleDomainsSameLocalPart(t *testing.T) {
	excluded := newEmailConstraints([]string{
		"a@example.com",
		"a@test.com",
	}, false)
	if excluded == nil {
		t.Fatal("newEmailConstraints returned nil")
	}

	for _, domain := range []string{"example.com", "test.com"} {
		mailbox := rfc2821Mailbox{local: "a", domain: domain}
		if constraint, found := excluded.query(mailbox); !found {
			t.Errorf("%s was not excluded", mailbox)
		} else if constraint != mailbox.String() {
			t.Errorf("constraint = %q, want %q", constraint, mailbox)
		}
	}
}

// Empty candidate names must fail closed without indexing s[0].
func TestExcludedDNSConstraintsEmptyCandidate(t *testing.T) {
	excluded := newDNSConstraints([]string{"example.com"}, false)
	if _, found := excluded.query(""); found {
		t.Fatal("empty DNS candidate unexpectedly matched an exclusion")
	}
}
