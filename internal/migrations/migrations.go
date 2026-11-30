package migrations

import (
	"database/sql"
	"errors"
	"fmt"

	"auth_service/internal/config"
	migrationfiles "auth_service/migrations"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func newMigrator(db config.DBConfig) (*migrate.Migrate, error) {
	source, err := iofs.New(migrationfiles.Files, ".")
	if err != nil {
		return nil, fmt.Errorf("load embedded migration files: %w", err)
	}
	m, err := migrate.NewWithSourceInstance("iofs", source, db.DBURL())
	if err != nil {
		return nil, fmt.Errorf("create migration instance: %w", err)
	}
	return m, nil
}

// RunMigrations applies all pending up migrations.
func RunMigrations(db config.DBConfig) error {
	m, err := newMigrator(db)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = m.Close()
	}()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("run up migrations: %w", err)
	}
	return nil
}

// MigrateDown rolls back all applied migrations.
func MigrateDown(db config.DBConfig) error {
	m, err := newMigrator(db)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = m.Close()
	}()

	if err := m.Down(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("run down migrations: %w", err)
	}
	return nil
}

// ResetAndMigrate drops all objects in the public schema (dev/test only) and reapplies migrations from scratch.
func ResetAndMigrate(db config.DBConfig) error {
	conn, err := sql.Open("pgx", db.DBURL())
	if err != nil {
		return fmt.Errorf("open db for reset: %w", err)
	}
	defer conn.Close()

	if _, err := conn.Exec(`DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		return fmt.Errorf("reset public schema: %w", err)
	}
	return RunMigrations(db)
}

// Migrate loads DB config from filename and runs up migrations.
func Migrate(filename string) error {
	db, err := config.LoadJsonDB(filename)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	return RunMigrations(db)
}
