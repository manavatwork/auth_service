package migrations

import (
	"errors"
	"fmt"

	migrationfiles "auth_service/migrations"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/source/iofs"

	"auth_service/internal/config"
)

func RunMigrations(db config.DB) error {

	source, err := iofs.New(migrationfiles.Files, ".")
	if err != nil {
		return fmt.Errorf("process loading migration files : %w", err)
	}

	m, err := migrate.NewWithSourceInstance("embed_migrations", source, db.DBURL())
	if err != nil {
		return fmt.Errorf("process create migration instance : %w", err)
	}

	err = m.Up()
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("process run migrations : %w", err)
	}

	return nil
}

func Migrate(filename string) error {
	db, err := config.LoadJsonDB(filename)
	if err != nil {
		return fmt.Errorf("process load config : %w", err)
	}
	return RunMigrations(db)
}
