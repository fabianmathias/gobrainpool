package gobrainpool

import "sync/atomic"

// Digest-length enforcement
//
// By default the package accepts a digest of any length and reads it the way
// crypto/ecdsa does, so SHA-1 and SHA-512 output both sign on any curve.
//
// SetEnforceApproved(true) restricts that for the signing and verification
// entry points: they then accept only a digest whose length equals the curve's
// byte size, which is 32 for BP256r1, 48 for BP384r1 and 64 for BP512r1. While
// enforcement is on:
//
//   - Sign, SignASN1 and SignDeterministicASN1 return an error and no
//     signature bytes.
//   - VerifyASN1 returns false without running the verification.
//
// The check runs at the start of each call, before any arithmetic or entropy
// consumption, so a rejected call has no side effects. The remaining entry
// points have no varying parameter at this layer and behave the same either
// way: GenerateKey, NewPrivateKey, NewPublicKey and ECDH.
//
// There is no per-call equivalent. Keeping separate state per goroutine needs
// goroutine-local storage, which an external package cannot obtain without
// depending on undocumented runtime internals, so the setting is a package-wide
// switch read atomically on call entry.
//
// The name is historical: "approved" here means that the digest length matches
// the curve, not that anything has been validated. See the package
// documentation.

var approvedModeEnforced atomic.Bool

// SetEnforceApproved turns digest-length enforcement on or off. Off is the
// default and matches stdlib crypto/ecdsa: any digest length is accepted. On,
// the signing and verification entry points reject a digest whose length
// differs from the curve byte size.
//
// Safe to call concurrently with crypto operations, since every service reads
// the flag atomically on entry. A call already in flight when the flag flips
// finishes under the setting it saw at entry, so flip the flag before starting
// a batch if the whole batch has to agree.
func SetEnforceApproved(on bool) { approvedModeEnforced.Store(on) }

// EnforceApproved reports whether digest-length enforcement is on.
func EnforceApproved() bool { return approvedModeEnforced.Load() }
