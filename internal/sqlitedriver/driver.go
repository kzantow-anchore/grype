// Package sqlitedriver registers the ncruces/go-sqlite3 database/sql driver under the "sqlite" name (in addition to
// the "sqlite3" name the driver registers itself), since syft (and go-rpmdb) open databases with sql.Open("sqlite", ...).
package sqlitedriver

import (
	"database/sql"
	"slices"

	"github.com/ncruces/go-sqlite3/driver"
)

const name = "sqlite"

func init() {
	// another sqlite driver may have already claimed this name (registering twice panics)
	if !slices.Contains(sql.Drivers(), name) {
		sql.Register(name, &driver.SQLite{})
	}
}
