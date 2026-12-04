// Package sqlite3 is an empty stand-in for github.com/mattn/go-sqlite3 (see the replace directive in grype's go.mod).
//
// go.podman.io/image blank-imports mattn/go-sqlite3, which registers a "sqlite3" database/sql driver in init (a stub
// when CGO_ENABLED=0). github.com/ncruces/go-sqlite3/driver registers the same name, and registering a name twice
// panics at startup. This module registers nothing, so "sqlite3" resolves to the ncruces driver for every user.
package sqlite3
