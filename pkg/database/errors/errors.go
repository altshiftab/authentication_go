package errors

import "errors"

var (
	ErrIdTokenAlreadyUsed = errors.New("id token already used")
	// The account was locked, removed or given another address after the sign-in read it and before
	// its authentication was inserted. The sign-in is refused, as it would have been a moment later.
	ErrAccountChanged = errors.New("account changed")
	// A device key is registered for the authentication already, and is never replaced.
	ErrDbscPublicKeyRegistered = errors.New("dbsc public key already registered")
)
