package config

import "testing"

func TestPrivacyConfigLoadsAndDefaultsDisabled(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("privacy:\n  ip-masquerade: true\n  device-masquerade: true\n"))
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if !IPMasqueradeEnabled(cfg) || !DeviceMasqueradeEnabled(cfg) {
		t.Fatalf("privacy flags were not loaded: %#v", cfg.Privacy)
	}
	if IPMasqueradeEnabled(nil) || DeviceMasqueradeEnabled(&Config{}) {
		t.Fatal("privacy flags should be disabled by default")
	}
}
