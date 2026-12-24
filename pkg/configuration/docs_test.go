package configuration

import (
	"os"
	"reflect"
	"regexp"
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

// TestLlmsTxtListsEveryPage fails when docs/llms.txt and the mkdocs.yml nav list different pages.
func TestLlmsTxtListsEveryPage(t *testing.T) {
	mkdocs, err := os.ReadFile("../../mkdocs.yml")
	if err != nil {
		t.Fatalf("cannot read mkdocs.yml: %v", err)
	}
	llms, err := os.ReadFile("../../docs/llms.txt")
	if err != nil {
		t.Fatalf("cannot read docs/llms.txt: %v", err)
	}
	siteURL := regexp.MustCompile(`(?m)^site_url: (\S+)$`).FindSubmatch(mkdocs)
	if siteURL == nil {
		t.Fatal("site_url is missing from mkdocs.yml")
	}
	pages := map[string]bool{}
	for _, page := range regexp.MustCompile(`(?m)^\s+- [^:\n]+: (\S+)\.md$`).FindAllSubmatch(mkdocs, -1) {
		if string(page[1]) != "index" {
			pages[string(siteURL[1])+string(page[1])+"/"] = true
		}
	}
	if len(pages) == 0 {
		t.Fatal("no page found in the mkdocs.yml nav")
	}
	linked := map[string]bool{}
	for _, link := range regexp.MustCompile(`\]\((`+regexp.QuoteMeta(string(siteURL[1]))+`[^)]*)\)`).FindAllSubmatch(llms, -1) {
		linked[string(link[1])] = true
		if !pages[string(link[1])] {
			t.Errorf("docs/llms.txt links %s, which is not a page of the mkdocs.yml nav", link[1])
		}
	}
	for page := range pages {
		if !linked[page] {
			t.Errorf("page %s is missing from docs/llms.txt", page)
		}
	}
}
