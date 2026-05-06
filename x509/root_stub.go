// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file replaces the platform-specific root_{darwin,linux,windows,...}.go
// files of upstream crypto/x509. The fork does not integrate with any
// operating-system trust store: consumers supply their own pinned roots via
// VerifyOptions.Roots. Keeping a single stub avoids dragging in cgo, the
// internal/macos package, and the per-OS certificate discovery code.

package x509

// systemVerify is never reached in practice because Verify always runs the
// pure-Go path when opts.Roots is non-nil. If a caller somehow triggers it,
// we fail closed.
func (c *Certificate) systemVerify(opts *VerifyOptions) (chains [][]*Certificate, err error) {
	return nil, SystemRootsError{}
}

// loadSystemRoots returns an empty pool; the fork does not read OS trust
// stores. Call SetFallbackRoots or VerifyOptions.Roots with your pinned set.
func loadSystemRoots() (*CertPool, error) {
	return NewCertPool(), nil
}
