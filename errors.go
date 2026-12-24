package nova

import "errors"

// Errors that callers can test for with errors.Is.
var (
	// ErrInvalid reports data that breaks the protocol: a bad signature, a wrong hash or a malformed record.
	ErrInvalid = errors.New("nova: invalid data")
	// ErrNotFound reports that something provably does not exist, such as an entry ID that is not in a version.
	ErrNotFound = errors.New("nova: not found")
	// ErrUnavailable reports that no peer or store has the data now. It may still exist.
	ErrUnavailable = errors.New("nova: unavailable")
	// ErrPermission reports signatures that the publishing policy does not accept.
	ErrPermission = errors.New("nova: not permitted")
	// ErrUntrusted reports an index signed by a different key than the expected one.
	ErrUntrusted = errors.New("nova: unexpected publisher")
	// ErrConflict reports a head that changed or a history that does not continue the expected version.
	ErrConflict = errors.New("nova: conflicting version")
	// ErrNoKey reports a missing or wrong peering key, encryption key or passphrase.
	ErrNoKey = errors.New("nova: key required")
	// ErrUnchanged reports that there is nothing new to publish.
	ErrUnchanged = errors.New("nova: nothing has changed")
)
