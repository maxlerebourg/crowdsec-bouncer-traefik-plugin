package configuration

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestReferenceDocumentsEveryOption fails when an option of Config is missing from the documentation site.
func TestReferenceDocumentsEveryOption(t *testing.T) {
	content, err := os.ReadFile("../../docs/reference/configuration.md")
	if err != nil {
		t.Fatalf("cannot read the configuration reference: %v", err)
	}
	doc := strings.ToLower(string(content))
	configType := reflect.TypeOf(Config{})
	for i := range configType.NumField() {
		name, _, _ := strings.Cut(configType.Field(i).Tag.Get("json"), ",")
		if name == "" {
			continue
		}
		if !strings.Contains(doc, "`"+strings.ToLower(name)+"`") {
			t.Errorf("option %s is missing from docs/reference/configuration.md", name)
		}
	}
}
