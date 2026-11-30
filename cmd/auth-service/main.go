package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"auth_service/internal/authentication"
	"auth_service/internal/authorization"
	"auth_service/internal/config"
	"auth_service/internal/database"
	"auth_service/internal/logger"
	"auth_service/internal/migrations"
	"auth_service/internal/populate"
	"auth_service/internal/proxy"
	"auth_service/internal/routing"
	"auth_service/internal/startup"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func main() {
	var configPath string

	rootCmd := &cobra.Command{
		Use:   "auth-service",
		Short: "Go Authentication, Authorization & Reverse Proxy Gateway",
	}
	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", "config/config.dev.json", "Path to application config.json")

	rootCmd.AddCommand(
		newServeCmd(&configPath),
		newMigrateCmd(&configPath),
		newSeedCmd(&configPath),
		newBootstrapAdminCmd(&configPath),
		newResetAdminPasswordCmd(&configPath),
		newKeygenCmd(),
	)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func newServeCmd(configPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP authentication & reverse proxy gateway",
		RunE: func(cmd *cobra.Command, args []string) error {
			log := logger.New()

			cfg, err := config.LoadConfig(*configPath)
			if err != nil {
				return err
			}
			if err := cfg.ValidateServe(); err != nil {
				return fmt.Errorf("invalid config: %w", err)
			}

			ctx := context.Background()
			store, err := database.Connect(ctx, cfg.DB)
			if err != nil {
				return err
			}
			defer store.Close()

			tokenMgr, err := authentication.NewTokenManagerFromConfig(cfg.JWT)
			if err != nil {
				return err
			}
			hasher := authentication.NewPasswordHasher(cfg.Argon2)
			refreshMgr := authentication.NewRefreshManager(store, cfg.JWT.RefreshTokenTTL())

			gwProxy, err := proxy.New(cfg.Proxy, log)
			if err != nil {
				return err
			}

			authCache := authorization.NewAuthCache()
			if err := authCache.LoadFromStore(ctx, store); err != nil {
				return fmt.Errorf("initialize 2D authorization matrix: %w", err)
			}
			uCount, pCount := authCache.Stats()
			log.Info("authorization matrix ready", "users", uCount, "permissions", pCount)

			handler, err := routing.BuildHandler(ctx, routing.ServerDeps{
				Config:         cfg,
				Store:          store,
				AuthCache:      authCache,
				TokenManager:   tokenMgr,
				PasswordHasher: hasher,
				RefreshManager: refreshMgr,
				Proxy:          gwProxy,
				Logger:         log,
			})
			if err != nil {
				return fmt.Errorf("build http router: %w", err)
			}

			srv := routing.NewHTTPServer(cfg.Server, handler)

			errCh := make(chan error, 1)
			go func() {
				log.Info("auth gateway listening", "addr", cfg.Server.ListenAddr, "upstream", cfg.Proxy.UpstreamURL)
				if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- err
				}
				close(errCh)
			}()

			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

			select {
			case err := <-errCh:
				return err
			case sig := <-sigCh:
				log.Info("shutdown signal received", "signal", sig.String())
				shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout())
				defer cancel()
				if err := srv.Shutdown(shutdownCtx); err != nil {
					log.Error("graceful shutdown failed", "error", err)
					return err
				}
				log.Info("auth gateway stopped cleanly")
				return nil
			}
		},
	}
}

func newMigrateCmd(configPath *string) *cobra.Command {
	var down bool
	var reset bool

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Run PostgreSQL schema migrations",
		RunE: func(cmd *cobra.Command, args []string) error {
			dbCfg, err := config.LoadJsonDB(*configPath)
			if err != nil {
				return err
			}
			switch {
			case reset:
				if err := migrations.ResetAndMigrate(dbCfg); err != nil {
					return err
				}
				fmt.Println("Database reset and migrated successfully.")
			case down:
				if err := migrations.MigrateDown(dbCfg); err != nil {
					return err
				}
				fmt.Println("Migrations rolled back successfully.")
			default:
				if err := migrations.RunMigrations(dbCfg); err != nil {
					return err
				}
				fmt.Println("Migrations applied successfully.")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&down, "down", false, "Roll back all migrations")
	cmd.Flags().BoolVar(&reset, "reset", false, "Drop and recreate public schema then migrate (dev/test only)")
	return cmd
}

func newSeedCmd(configPath *string) *cobra.Command {
	var seedPath string
	var syncCatalog bool

	cmd := &cobra.Command{
		Use:   "seed",
		Short: "Add or update roles and permissions from a seed.json file",
		RunE: func(cmd *cobra.Command, args []string) error {
			if seedPath == "" {
				return fmt.Errorf("--seed <path/to/seed.json> is required")
			}
			cfg, err := config.LoadConfig(*configPath)
			if err != nil {
				return err
			}
			if err := cfg.ValidateDB(); err != nil {
				return err
			}
			seedCfg, err := config.LoadSeedConfig(seedPath)
			if err != nil {
				return err
			}

			ctx := context.Background()
			store, err := database.Connect(ctx, cfg.DB)
			if err != nil {
				return err
			}
			defer store.Close()

			res, err := populate.SeedFromConfig(ctx, store, seedCfg, syncCatalog)
			if err != nil {
				return err
			}
			fmt.Printf("Seed complete: %d permissions upserted, %d roles upserted.\n", res.PermissionsUpserted, res.RolesUpserted)
			return nil
		},
	}
	cmd.Flags().StringVarP(&seedPath, "seed", "s", "", "Path to seed.json containing permissions and roles")
	cmd.Flags().BoolVar(&syncCatalog, "sync-catalog", true, "Also upsert all developer-registered BusinessRoutes into permissions")
	return cmd
}

func newBootstrapAdminCmd(configPath *string) *cobra.Command {
	var username string
	var password string

	cmd := &cobra.Command{
		Use:   "bootstrap-admin",
		Short: "Create the initial reserved administrator account",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.LoadConfig(*configPath)
			if err != nil {
				return err
			}
			if err := cfg.ValidateDB(); err != nil {
				return err
			}

			if username == "" {
				fmt.Print("Admin username: ")
				reader := bufio.NewReader(os.Stdin)
				line, err := reader.ReadString('\n')
				if err != nil {
					return err
				}
				username = strings.TrimSpace(line)
			}
			if password == "" {
				p, err := promptPassword("Admin password: ")
				if err != nil {
					return err
				}
				confirm, err := promptPassword("Confirm password: ")
				if err != nil {
					return err
				}
				if p != confirm {
					return fmt.Errorf("passwords do not match")
				}
				password = p
			}

			ctx := context.Background()
			store, err := database.Connect(ctx, cfg.DB)
			if err != nil {
				return err
			}
			defer store.Close()

			hasher := authentication.NewPasswordHasher(cfg.Argon2)
			adminUser, err := startup.BootstrapAdmin(ctx, store, hasher, username, password)
			if err != nil {
				return err
			}
			fmt.Printf("Administrator %q created (id=%s).\n", adminUser.Username, adminUser.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "Administrator username (prompted if omitted)")
	cmd.Flags().StringVar(&password, "password", "", "Administrator password (prompted without echo if omitted)")
	return cmd
}

func newResetAdminPasswordCmd(configPath *string) *cobra.Command {
	var password string

	cmd := &cobra.Command{
		Use:   "reset-admin-password",
		Short: "Recovery command to reset the reserved administrator password",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.LoadConfig(*configPath)
			if err != nil {
				return err
			}
			if err := cfg.ValidateDB(); err != nil {
				return err
			}

			if password == "" {
				p, err := promptPassword("New admin password: ")
				if err != nil {
					return err
				}
				confirm, err := promptPassword("Confirm password: ")
				if err != nil {
					return err
				}
				if p != confirm {
					return fmt.Errorf("passwords do not match")
				}
				password = p
			}

			ctx := context.Background()
			store, err := database.Connect(ctx, cfg.DB)
			if err != nil {
				return err
			}
			defer store.Close()

			hasher := authentication.NewPasswordHasher(cfg.Argon2)
			adminUser, err := startup.ResetAdminPassword(ctx, store, hasher, password)
			if err != nil {
				return err
			}
			fmt.Printf("Administrator %q password reset and existing refresh tokens revoked.\n", adminUser.Username)
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "New administrator password (prompted without echo if omitted)")
	return cmd
}

func newKeygenCmd() *cobra.Command {
	var outDir string
	var prefix string

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 PEM keypair for JWT signing",
		RunE: func(cmd *cobra.Command, args []string) error {
			privPath, pubPath, err := authentication.GenerateEd25519KeyPairFiles(outDir, prefix)
			if err != nil {
				return err
			}
			fmt.Printf("Generated Ed25519 keypair:\n  Private: %s\n  Public:  %s\n", privPath, pubPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&outDir, "out-dir", "config/keys", "Directory to write PEM key files")
	cmd.Flags().StringVar(&prefix, "prefix", "ed25519_v1", "Filename prefix for generated keys")
	return cmd
}

func promptPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Println()
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
