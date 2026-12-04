package gormadapter

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// more rows than SQLite allows bind parameters (SQLITE_MAX_VARIABLE_NUMBER = 32766), so any query binding one
// parameter per row would fail
const moreThanMaxVariables = 40000

type arrayTestParent struct {
	ID   int64 `gorm:"primaryKey"`
	Name string
}

type arrayTestChild struct {
	ID       int64 `gorm:"primaryKey"`
	ParentID *int64
	Parent   *arrayTestParent
}

func openArrayTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "test.db"), WithTruncate(true, []any{&arrayTestParent{}, &arrayTestChild{}}, nil))
	require.NoError(t, err)
	t.Cleanup(func() {
		if d, err := db.DB(); err == nil {
			_ = d.Close()
		}
	})

	var parents []arrayTestParent
	var children []arrayTestChild
	for i := range moreThanMaxVariables {
		id := int64(i + 1)
		parents = append(parents, arrayTestParent{ID: id, Name: "parent"})
		children = append(children, arrayTestChild{ID: id, ParentID: &id})
	}
	require.NoError(t, db.CreateInBatches(parents, 1000).Error)
	require.NoError(t, db.CreateInBatches(children, 1000).Error)
	return db
}

func TestArray(t *testing.T) {
	db := openArrayTestDB(t)

	t.Run("binds a slice as a single parameter", func(t *testing.T) {
		ids := make([]int64, 0, moreThanMaxVariables)
		for i := range moreThanMaxVariables {
			ids = append(ids, int64(i+1))
		}
		var got []arrayTestParent
		require.NoError(t, db.Where("id IN array(?)", Array(ids)).Find(&got).Error)
		assert.Len(t, got, moreThanMaxVariables)
	})

	t.Run("strings", func(t *testing.T) {
		var count int64
		require.NoError(t, db.Model(&arrayTestParent{}).Where("name IN array(?)", Array([]string{"parent", "other"})).Count(&count).Error)
		assert.Equal(t, int64(moreThanMaxVariables), count)
	})

	t.Run("empty slice matches nothing", func(t *testing.T) {
		var got []arrayTestParent
		require.NoError(t, db.Where("id IN array(?)", Array([]int64{})).Find(&got).Error)
		assert.Empty(t, got)
	})

	t.Run("preload with more parents than bind parameters", func(t *testing.T) {
		var got []arrayTestChild
		require.NoError(t, db.Preload("Parent").Find(&got).Error)
		require.Len(t, got, moreThanMaxVariables)
		for _, c := range got {
			require.NotNil(t, c.Parent)
			require.Equal(t, *c.ParentID, c.Parent.ID)
		}
	})
}

func TestInToArray(t *testing.T) {
	db := openArrayTestDB(t)
	dryRun := func() *gorm.DB {
		return db.Session(&gorm.Session{DryRun: true})
	}
	col := clause.Column{Table: clause.CurrentTable, Name: "id"}
	id := int64(1)

	tests := []struct {
		name    string
		query   *gorm.DB
		wantSQL string
	}{
		{
			name:    "multiple values are rewritten",
			query:   dryRun().Where(clause.IN{Column: col, Values: []any{int64(1), &id, 3}}).Find(&[]arrayTestParent{}),
			wantSQL: "SELECT * FROM `array_test_parents` WHERE `array_test_parents`.`id` IN array(?)",
		},
		{
			name:    "single value is left as equality",
			query:   dryRun().Where(clause.IN{Column: col, Values: []any{int64(1)}}).Find(&[]arrayTestParent{}),
			wantSQL: "SELECT * FROM `array_test_parents` WHERE `array_test_parents`.`id` = ?",
		},
		{
			name: "composite keys are left as-is",
			query: dryRun().Where(clause.IN{
				Column: []clause.Column{col, {Table: clause.CurrentTable, Name: "name"}},
				Values: []any{[]any{int64(1), "a"}, []any{int64(2), "b"}},
			}).Find(&[]arrayTestParent{}),
			wantSQL: "SELECT * FROM `array_test_parents` WHERE (`array_test_parents`.`id`,`array_test_parents`.`name`) IN ((?,?),(?,?))",
		},
		{
			name:    "explicit IN expressions are left as-is",
			query:   dryRun().Where("id IN ?", []int64{1, 2}).Find(&[]arrayTestParent{}),
			wantSQL: "SELECT * FROM `array_test_parents` WHERE id IN (?,?)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.query.Error)
			assert.Equal(t, tt.wantSQL, tt.query.Statement.SQL.String())
		})
	}
}
