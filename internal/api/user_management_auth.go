package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/buildinfo"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/usermanagement"
)

func (s *Server) managementAccessMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-CPA-VERSION", buildinfo.Version)
		c.Header("X-CPA-COMMIT", buildinfo.Commit)
		c.Header("X-CPA-BUILD-DATE", buildinfo.BuildDate)

		if s.tryManagementUserSession(c) {
			c.Next()
			return
		}
		if c.IsAborted() {
			return
		}

		clientIP := c.ClientIP()
		localClient := clientIP == "127.0.0.1" || clientIP == "::1"
		provided := managementKeyFromRequest(c)
		allowed, statusCode, errMsg := s.mgmt.AuthenticateManagementKey(clientIP, localClient, provided)
		if !allowed {
			c.AbortWithStatusJSON(statusCode, gin.H{"error": errMsg})
			return
		}
		c.Set("managementAuth", "management_key")
		c.Next()
	}
}

// managementV8AccessMiddleware permits ordinary user sessions to read the
// credential data required by the read-only total-quota page. All other v8
// management requests continue through the management-key middleware.
func (s *Server) managementV8AccessMiddleware() gin.HandlerFunc {
	managementMiddleware := s.mgmt.Middleware()
	return func(c *gin.Context) {
		if s.tryManagementUserSession(c) {
			switch c.GetString("managementAuth") {
			case "ordinary_user_session":
				c.Next()
				return
			case "user_session":
				// The session was already authenticated against the user store.
				// Install the normal v8 management context without treating its
				// token as a management key.
				s.mgmt.SetAuthenticatedSessionContext(c)
				c.Next()
				return
			}
		}
		if c.IsAborted() {
			return
		}
		managementMiddleware(c)
	}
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
		(path == "/v8/management/credentials" || path == "/v8/management/credentials/download"):
		return true
	case c.Request.Method == http.MethodPost && path == "/v8/management/requests/api-call":
		return true
	default:
		return false
	}
}

func managementKeyFromRequest(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if key := userSessionTokenFromRequest(c); key != "" {
		return key
	}
	if key := strings.TrimSpace(c.GetHeader("X-Management-Key")); key != "" {
		return key
	}
	// The management panel uses the standard Bearer header for both v8
	// management requests and the local user-management routes. Keep the
	// legacy X-Management-Key header supported, while accepting Authorization
	// here so the two route families share one credential transport.
	auth := strings.TrimSpace(c.GetHeader("Authorization"))
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		return strings.TrimSpace(parts[1])
	}
	return auth
}
