package logging

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestRecordProviderRequestAuditWritesCompleteClaudeHeaders(t *testing.T) {
	logDir := t.TempDir()
	originalLogDirResolver := providerRequestAuditLogDir
	providerRequestAuditLogDir = func(*config.Config) string { return logDir }
	t.Cleanup(func() { providerRequestAuditLogDir = originalLogDirResolver })

	headers := http.Header{
		"Authorization": {"Bearer secret-token"},
		"User-Agent":    {"claude-cli/2.1.63"},
		"X-Client-IP":   {"198.51.100.42"},
	}
	RecordProviderRequestAudit(context.Background(), &config.Config{LoggingToFile: true}, "claude", "https://api.anthropic.com/v1/messages", http.MethodPost, headers, []byte(`{"model":"claude-test"}`))

	content, errRead := os.ReadFile(filepath.Join(logDir, claudeCodexRequestAuditLogFileName))
	if errRead != nil {
		t.Fatalf("ReadFile() error = %v", errRead)
	}
	var entry ProviderRequestAudit
	if errUnmarshal := json.Unmarshal(content, &entry); errUnmarshal != nil {
		t.Fatalf("Unmarshal() error = %v; content=%s", errUnmarshal, content)
	}
	if entry.Provider != "claude" || entry.Headers["User-Agent"][0] != "claude-cli/2.1.63" {
		t.Fatalf("entry = %#v", entry)
	}
	if got := entry.Headers["Authorization"][0]; got != "Bearer secret-token" {
		t.Fatalf("Authorization = %q, want complete value", got)
	}
	if entry.RequestBody != `{"model":"claude-test"}` {
		t.Fatalf("RequestBody = %q", entry.RequestBody)
	}
}

func TestRecordProviderRequestAuditSkipsOtherProvidersAndDisabledFileLogging(t *testing.T) {
	logDir := t.TempDir()
	originalLogDirResolver := providerRequestAuditLogDir
	providerRequestAuditLogDir = func(*config.Config) string { return logDir }
	t.Cleanup(func() { providerRequestAuditLogDir = originalLogDirResolver })

	RecordProviderRequestAudit(context.Background(), &config.Config{LoggingToFile: true}, "gemini", "https://example.test", http.MethodPost, nil, nil)
	RecordProviderRequestAudit(context.Background(), &config.Config{}, "codex", "https://example.test", http.MethodPost, nil, nil)

	if _, errStat := os.Stat(filepath.Join(logDir, claudeCodexRequestAuditLogFileName)); !os.IsNotExist(errStat) {
		t.Fatalf("audit log exists or unexpected stat error: %v", errStat)
	}
}
