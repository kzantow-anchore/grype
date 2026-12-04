package gormadapter

import (
	"database/sql/driver"
	"fmt"

	"github.com/ncruces/go-sqlite3"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Array binds a Go slice as a single SQL parameter for the array table-valued function (registered on every connection
// opened by Open), e.g. db.Where("id IN array(?)", Array(ids)). Unlike gorm's expansion of "IN ?" into one bind
// parameter per element, this is a single parameter regardless of length, so callers never need to batch to stay under
// SQLITE_MAX_VARIABLE_NUMBER. Elements must be ints, floats, bools, strings or byte slices (or named types of these).
func Array(values any) any {
	return sqlite3.Pointer(values)
}

// registerInArrayCallback rewrites single-column IN conditions built by gorm (most notably for preloads, which bind one
// parameter per parent row) into "col IN array(?)" before the query SQL is built.
func registerInArrayCallback(db *gorm.DB) error {
	if err := db.Callback().Query().Before("gorm:query").Register("grype:in_array", inToArray); err != nil {
		return fmt.Errorf("unable to register IN array callback: %w", err)
	}
	return nil
}

func inToArray(db *gorm.DB) {
	c, ok := db.Statement.Clauses["WHERE"]
	if !ok {
		return
	}
	where, ok := c.Expression.(clause.Where)
	if !ok {
		return
	}

	var exprs []clause.Expression
	for i, e := range where.Exprs {
		in, ok := e.(clause.IN)
		if !ok {
			continue
		}
		arr, ok := newInArray(in)
		if !ok {
			continue
		}
		if exprs == nil {
			// copy rather than mutate, the slice may be shared with the statement this one was cloned from
			exprs = append([]clause.Expression(nil), where.Exprs...)
		}
		exprs[i] = arr
	}
	if exprs == nil {
		return
	}

	where.Exprs = exprs
	c.Expression = where
	db.Statement.Clauses["WHERE"] = c
}

type inArray struct {
	column any
	values []any
}

func newInArray(in clause.IN) (inArray, bool) {
	// gorm already renders 0 values as "IN (NULL)" and 1 value as "= ?"
	if len(in.Values) < 2 {
		return inArray{}, false
	}
	switch in.Column.(type) {
	case clause.Column, string:
	default:
		// composite keys (e.g. []clause.Column) compare row values, which the array function can't provide
		return inArray{}, false
	}

	values := make([]any, len(in.Values))
	for i, v := range in.Values {
		// normalize the same way database/sql would (dereference pointers, call driver.Valuer, named types -> base types)
		dv, err := driver.DefaultParameterConverter.ConvertValue(v)
		if err != nil {
			return inArray{}, false
		}
		switch dv.(type) {
		case nil, int64, float64, bool, string, []byte:
			values[i] = dv
		default:
			// e.g. time.Time, which the array function does not support
			return inArray{}, false
		}
	}
	return inArray{column: in.Column, values: values}, true
}

func (in inArray) Build(builder clause.Builder) {
	builder.WriteQuoted(in.column)
	_, _ = builder.WriteString(" IN array(")
	builder.AddVar(builder, Array(in.values))
	_ = builder.WriteByte(')')
}
