package exploration

import "errors"

var (
	// ErrNilDB indicates a nil PostgreSQL *sql.DB handle was supplied.
	ErrNilDB = errors.New("exploration: database handle must not be nil")
	// ErrNilTx indicates a nil *sql.Tx transaction handle was supplied.
	ErrNilTx = errors.New("exploration: transaction handle must not be nil")
	// ErrValidation indicates malformed identifiers, filters, or exploration payload fields.
	ErrValidation = errors.New("exploration: validation failed")
	// ErrNotFound indicates the target project or exploration does not exist.
	ErrNotFound = errors.New("exploration: resource not found")
	// ErrForbidden indicates caller does not own the parent project.
	ErrForbidden = errors.New("exploration: caller does not own project")
)
