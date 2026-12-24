package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/usermanagement"
)

func (s *Server) managementAccessMiddleware() gin.HandlerFunc {
	key := s.mgmt.Middleware()
	admin := s.mgmt.AdminSessionMiddleware()
	return func(c *gin.Context) {
		if s.tryManagementUserSession(c) {
			if c.GetString("managementAuth") == "user_session" {
				admin(c)
			} else {
				c.Next()
			}
			return
		}
		if c.IsAborted() {
			return
		}
		c.Set("managementAuth", "management_key")
		key(c)
	}
}

// Both route groups use the same identity and remote access checks for administrators.
func (s *Server) managementV8AccessMiddleware() gin.HandlerFunc {
	return s.managementAccessMiddleware()
}

func (s *Server) tryManagementUserSession(c *gin.Context) bool {
	cfg := s.getConfig()
	if s != nil && s.userManagementConfigSource != nil {
		cfg = s.userManagementConfigSource
	}
	if s == nil || cfg == nil || !cfg.UserManagement.Enabled {
		return false
	}
	token := userSessionTokenFromRequest(c)
	if token == "" {
		return false
	}
	s.userManagementMu.RLock()
	store := s.userStore
	s.userManagementMu.RUnlock()
	if store == nil {
		return false
	}
	principal, err := usermanagement.NewSessionService(store, store).ResolvePrincipal(c.Request.Context(), token)
	if err != nil {
		return false
	}
	c.Set("userPrincipal", principal)
	if principal.Role == usermanagement.UserRoleAdmin {
		c.Set("managementAuth", "user_session")
		return true
	}
	if cfg.UserManagement.Quota.AllowUserViewTotalRemaining && isOrdinaryUserManagementRoute(c) {
		c.Set("managementAuth", "ordinary_user_session")
		return true
	}
	if principal.Role != usermanagement.UserRoleAdmin {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "admin role required"})
		return false
	}
	return true
}

func isOrdinaryUserManagementRoute(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.URL == nil {
		return false
	}
	path := strings.TrimRight(c.Request.URL.Path, "/")
	switch {
	case c.Request.Method == http.MethodGet && path == "/v0/management/auth-files":
		return true
	case c.Request.Method == http.MethodPost && path == "/v0/management/api-call":
		return true
	case c.Request.Method == http.MethodGet &&
		path == "/v8/management/credentials":
		return true
	case c.Request.Method == http.MethodPost && path == "/v8/management/requests/api-call":
		return true
	default:
		return false
	}
}
