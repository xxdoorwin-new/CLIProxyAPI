package logging

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	log "github.com/sirupsen/logrus"
)

const claudeCodexRequestAuditLogFileName = "claude-codex-requests.log"

var (
	providerRequestAuditMu     sync.Mutex
	providerRequestAuditLogDir = ResolveLogDirectory
)

// ProviderRequestAudit contains the final HTTP request sent to a Claude or
// Codex upstream. Headers and body are kept intact, including credentials, so
// this file must be protected. Response bodies are not included; the existing
// request-log feature captures those when needed.
type ProviderRequestAudit struct {
	Provider    string              `json:"provider"`
	UpstreamURL string              `json:"upstream_url,omitempty"`
	Method      string              `json:"method,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	RequestBody string              `json:"request_body,omitempty"`
	Timestamp   time.Time           `json:"timestamp"`
}

// RecordProviderRequestAudit appends one JSON record for every Claude or Codex
// upstream request while file logging is enabled. It records the complete
// final request headers and body, including credentials and cookies.
func RecordProviderRequestAudit(_ context.Context, cfg *config.Config, provider, upstreamURL, method string, headers http.Header, body []byte) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if cfg == nil || !cfg.LoggingToFile || (provider != "claude" && provider != "codex") {
		return
	}

	entry := ProviderRequestAudit{
		Provider:    provider,
		UpstreamURL: strings.TrimSpace(upstreamURL),
		Method:      strings.TrimSpace(method),
		Headers:     cloneAuditHeaders(headers),
		RequestBody: string(body),
		Timestamp:   time.Now().UTC(),
	}

	if errWrite := appendProviderRequestAudit(cfg, entry); errWrite != nil {
		log.WithError(errWrite).Warn("failed to write Claude/Codex request audit log")
		return
	}
}

func cloneAuditHeaders(headers http.Header) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	return map[string][]string(headers.Clone())
}

func appendProviderRequestAudit(cfg *config.Config, entry ProviderRequestAudit) error {
	logDir := providerRequestAuditLogDir(cfg)
	if errMkdir := os.MkdirAll(logDir, 0o755); errMkdir != nil {
		return errMkdir
	}
	encoded, errMarshal := json.Marshal(entry)
	if errMarshal != nil {
		return errMarshal
	}

	providerRequestAuditMu.Lock()
	defer providerRequestAuditMu.Unlock()
	file, errOpen := os.OpenFile(filepath.Join(logDir, claudeCodexRequestAuditLogFileName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if errOpen != nil {
		return errOpen
	}
	defer func() {
		if errClose := file.Close(); errClose != nil {
			log.WithError(errClose).Warn("failed to close Claude/Codex request audit log")
		}
	}()
	_, errWrite := file.Write(append(encoded, '\n'))
	return errWrite
}
