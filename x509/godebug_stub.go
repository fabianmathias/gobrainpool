// Copyright 2026 gobrainpool-x509 authors.
// Use of this source code is governed by a BSD-style license.

// godebug_stub.go provides a no-op replacement for stdlib internal/godebug.
// Upstream crypto/x509 uses godebug.Setting to expose runtime toggles via
// GODEBUG=x509...=... environment variables. Outside the Go source tree
// internal/godebug is unreachable, and shipping a fork copy is more drift
// than this fork wants to carry. We instead bind every x509 toggle to the
// stable, modern default — Value() always returns "" so each call site
// follows the default branch — which matches Go 1.26's defaults and
// removes the ability to opt back into the legacy behaviors.

package x509

type godebugSetting struct{}

func (godebugSetting) Value() string  { return "" }
func (godebugSetting) IncNonDefault() {}
