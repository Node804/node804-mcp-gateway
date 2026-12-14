package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var secretRules = []secretRule{
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{"aws-access-key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`)},
	{"github-pat", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"stripe-live-key", regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`)},
}

var scanExts = map[string]bool{
	".go": true, ".html": true, ".css": true, ".js": true,
	".ps1": true, ".sh": true, ".yml": true, ".yaml": true,
	".md": true, ".toml": true, ".json": true, ".txt": true,
}

func checkSecrets(root string) error {
	fmt.Println("==> secret scan")
	var findings []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return err
		}
		if !scanExts[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if rel == "scripts/check/security.go" || rel == "scripts/check/main_test.go" {
			return nil
		}
		findings = append(findings, scanFileSecrets(path, rel)...)
		return nil
	})
	if err != nil {
		return err
	}
	if len(findings) > 0 {
		return fmt.Errorf("secret scan failed:\n  %s", strings.Join(findings, "\n  "))
	}
	return nil
}

func scanFileSecrets(path, rel string) []string {
	// #nosec G304 -- path comes from WalkDir under repo root.
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", rel, err)}
	}
	var findings []string
	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "secret-scan:ignore") {
			continue
		}
		for _, rule := range secretRules {
			if rule.re.MatchString(line) {
				findings = append(findings, fmt.Sprintf("%s:%d: matched %s; remove secret or use synthetic fixture", rel, i+1, rule.name))
			}
		}
	}
	return findings
}
