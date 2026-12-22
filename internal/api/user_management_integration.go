package api

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	useraccess "github.com/router-for-me/CLIProxyAPI/v8/internal/access/user_access"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usermanagement"
	log "github.com/sirupsen/logrus"
)

func (s *Server) applyUserManagementConfig(cfg *config.Config) {
	if s == nil || cfg == nil || !cfg.UserManagement.Enabled {
		s.closeUserManagementStore()
		useraccess.Register(nil, nil, nil, false)
		return
	}
	if cfg.UserManagement.Storage.Driver != "" && cfg.UserManagement.Storage.Driver != config.DefaultUserManagementStorage {
		log.Errorf("user management storage driver %q is not supported", cfg.UserManagement.Storage.Driver)
		s.closeUserManagementStore()
		return
	}
	dbPath, err := resolveUserManagementSQLitePath(cfg, s.configFilePath)
	if err != nil {
		log.Errorf("failed to resolve user management sqlite path: %v", err)
		s.closeUserManagementStore()
		return
	}

	s.userManagementMu.RLock()
	store := s.userStore
	currentPath := s.userStorePath
	s.userManagementMu.RUnlock()
	if store != nil && currentPath == dbPath {
		useraccess.Register(store, store, cfg.APIKeys, true)
		registerUserUsageLedgerPlugin(store, cfg.UserManagement.Quota.MissingUsageCredits)
		return
	}

	s.closeUserManagementStore()
	store, err = usermanagement.OpenSQLiteStore(context.Background(), usermanagement.SQLiteConfig{Path: dbPath})
	if err != nil {
		log.Errorf("failed to open user management sqlite store: %v", err)
		return
	}
	s.userManagementMu.Lock()
	s.userStore = store
	s.userStorePath = dbPath
	s.userModelPolicy = usermanagement.NewModelPolicyService(store)
	s.userManagementMu.Unlock()
	useraccess.Register(store, store, cfg.APIKeys, true)
	registerUserUsageLedgerPlugin(store, cfg.UserManagement.Quota.MissingUsageCredits)
	log.Infof("user management sqlite store initialized at %s", dbPath)
}

func (s *Server) closeUserManagementStore() {
	if s == nil {
		return
	}
	useraccess.Register(nil, nil, nil, false)
	unregisterUserUsageLedgerPlugin()
	s.userManagementMu.Lock()
	store := s.userStore
	s.userStore = nil
	s.userStorePath = ""
	s.userModelPolicy = nil
	s.userManagementMu.Unlock()
	if store != nil {
		if err := store.Close(); err != nil {
			log.Errorf("failed to close user management sqlite store: %v", err)
		}
	}
}

func resolveUserManagementSQLitePath(cfg *config.Config, configFilePath string) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("config is nil")
	}
	path := strings.TrimSpace(cfg.UserManagement.Storage.Path)
	if path == "" {
		baseDir := strings.TrimSpace(filepath.Dir(configFilePath))
		if baseDir == "" || baseDir == "." {
			if wd, err := os.Getwd(); err == nil {
				baseDir = wd
			}
		}
		path = filepath.Join(baseDir, "user-management.sqlite")
	}
	if strings.HasPrefix(path, "file:") || path == ":memory:" {
		return path, nil
	}
	if !filepath.IsAbs(path) {
		baseDir := strings.TrimSpace(filepath.Dir(configFilePath))
		if baseDir == "" || baseDir == "." {
			if wd, err := os.Getwd(); err == nil {
				baseDir = wd
			}
		}
		path = filepath.Join(baseDir, path)
	}
	return filepath.Abs(path)
}

func (s *Server) userModelPolicyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s == nil {
			c.Next()
			return
		}
		s.userManagementMu.RLock()
		policy := s.userModelPolicy
		store := s.userStore
		s.userManagementMu.RUnlock()
		metadata, hasMetadata := c.Get("accessMetadata")
		metadataMap, metadataOK := metadata.(map[string]string)
		if (!hasMetadata || !metadataOK || strings.TrimSpace(metadataMap["user_id"]) == "") && store != nil {
			if userID, keyID := s.resolveUserAPIKeyPrincipal(c, store); userID != "" {
				c.Set("accessMetadata", map[string]string{"user_id": string(userID), "api_key_id": string(keyID)})
			}
		}
		UserModelPolicyMiddleware(policy)(c)
	}
}

func (s *Server) resolveUserAPIKeyPrincipal(c *gin.Context, store *usermanagement.SQLiteStore) (usermanagement.UserID, usermanagement.APIKeyID) {
	if c == nil || store == nil {
		return "", ""
	}
	token := strings.TrimSpace(c.GetHeader("Authorization"))
	parts := strings.SplitN(token, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		token = strings.TrimSpace(parts[1])
	}
	if token == "" {
		token = strings.TrimSpace(c.GetHeader("X-Api-Key"))
	}
	if token == "" {
		return "", ""
	}
	bindings, err := store.FindCurrentAPIKeyByFingerprint(c.Request.Context(), usermanagement.ConfiguredAPIKeyFingerprint(token))
	if err != nil || len(bindings) == 0 {
		return "", ""
	}
	for _, binding := range bindings {
		if binding.Status == usermanagement.APIKeyStatusActive {
			return binding.UserID, binding.ID
		}
	}
	return "", ""
}

func (s *Server) userQuotaMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s == nil {
			c.Next()
			return
		}
		s.userManagementMu.RLock()
		store := s.userStore
		s.userManagementMu.RUnlock()
		if store == nil {
			c.Next()
			return
		}
		UserQuotaMiddleware(usermanagement.NewQuotaService(store, store))(c)
	}
}
