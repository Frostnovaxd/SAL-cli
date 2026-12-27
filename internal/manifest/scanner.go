package manifest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// RepoInfo holds locally detected metadata about a repository.
type RepoInfo struct {
	ProjectName      string
	Description      string
	GitCommitSHA     string
	RepositoryURL    string
	License          string
	PrimaryLanguages []string
	ReadmeContent    string
	MetadataFiles    map[string]string
}

const (
	maxReadmeBytes   = 12 * 1024
	maxMetadataBytes = 4 * 1024
)

// ScanRepo inspects dir locally for git HEAD, LICENSE, primary languages, README, and top-level metadata files.
// It never walks deep source trees or reads arbitrary source files.
func ScanRepo(dir string) (*RepoInfo, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}

	info := &RepoInfo{
		ProjectName:   filepath.Base(absDir),
		MetadataFiles: make(map[string]string),
	}

	info.GitCommitSHA = detectGitHEAD(absDir)
	info.RepositoryURL = detectGitRemoteURL(absDir)
	info.License = detectLicense(absDir)
	info.PrimaryLanguages = detectLanguages(absDir)
	info.ReadmeContent = readFirstExisting(absDir, []string{"README.md", "README.MD", "readme.md", "README.txt", "README"}, maxReadmeBytes)

	// Read top-level package/project metadata files for both deterministic enrichment and --ai context.
	metadataCandidates := []string{
		"go.mod",
		"package.json",
		"Cargo.toml",
		"pyproject.toml",
		"composer.json",
		"pom.xml",
		"Gemfile",
		"mix.exs",
		"Package.swift",
	}
	for _, name := range metadataCandidates {
		if content := readTruncated(filepath.Join(absDir, name), maxMetadataBytes); content != "" {
			info.MetadataFiles[name] = content
		}
	}

	// Enrich project name, description, and license from metadata files if available.
	if pkgJSON, ok := info.MetadataFiles["package.json"]; ok {
		var pkg struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			License     string `json:"license"`
		}
		if json.Unmarshal([]byte(pkgJSON), &pkg) == nil {
			if pkg.Name != "" {
				info.ProjectName = pkg.Name
			}
			if pkg.Description != "" && info.Description == "" {
				info.Description = pkg.Description
			}
			if pkg.License != "" && info.License == "" {
				info.License = pkg.License
			}
		}
	}
	if cargoToml, ok := info.MetadataFiles["Cargo.toml"]; ok {
		if name := extractTomlString(cargoToml, "name"); name != "" {
			info.ProjectName = name
		}
		if desc := extractTomlString(cargoToml, "description"); desc != "" && info.Description == "" {
			info.Description = desc
		}
		if lic := extractTomlString(cargoToml, "license"); lic != "" && info.License == "" {
			info.License = lic
		}
	}
	if pyproject, ok := info.MetadataFiles["pyproject.toml"]; ok {
		if name := extractTomlString(pyproject, "name"); name != "" {
			info.ProjectName = name
		}
		if desc := extractTomlString(pyproject, "description"); desc != "" && info.Description == "" {
			info.Description = desc
		}
	}
	if goMod, ok := info.MetadataFiles["go.mod"]; ok {
		if modName := extractGoModule(goMod); modName != "" {
			parts := strings.Split(modName, "/")
			info.ProjectName = parts[len(parts)-1]
			if info.RepositoryURL == "" && (strings.HasPrefix(modName, "github.com/") || strings.HasPrefix(modName, "gitlab.com/")) {
				info.RepositoryURL = "https://" + modName
			}
		}
	}

	if info.License == "" {
		info.License = "UNLICENSED"
	}
	if len(info.PrimaryLanguages) == 0 {
		info.PrimaryLanguages = []string{"Unknown"}
	}

	return info, nil
}

func detectGitHEAD(dir string) string {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func detectGitRemoteURL(dir string) string {
	cmd := exec.Command("git", "config", "--get", "remote.origin.url")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(string(out))
	if raw == "" {
		return ""
	}
	// Normalize git@github.com:org/repo.git -> https://github.com/org/repo
	if strings.HasPrefix(raw, "git@") {
		trimmed := strings.TrimPrefix(raw, "git@")
		trimmed = strings.Replace(trimmed, ":", "/", 1)
		raw = "https://" + trimmed
	}
	raw = strings.TrimSuffix(raw, ".git")
	return raw
}

func detectLicense(dir string) string {
	content := readFirstExisting(dir, []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.txt"}, 4096)
	if content == "" {
		return ""
	}
	lower := strings.ToLower(content)
	switch {
	case strings.Contains(lower, "apache license") && strings.Contains(lower, "version 2.0"):
		return "Apache-2.0"
	case strings.Contains(lower, "mit license") || strings.Contains(lower, "permission is hereby granted, free of charge"):
		return "MIT"
	case strings.Contains(lower, "gnu general public license") && strings.Contains(lower, "version 3"):
		return "GPL-3.0-only"
	case strings.Contains(lower, "gnu general public license") && strings.Contains(lower, "version 2"):
		return "GPL-2.0-only"
	case strings.Contains(lower, "gnu affero general public license") && strings.Contains(lower, "version 3"):
		return "AGPL-3.0-only"
	case strings.Contains(lower, "mozilla public license") && strings.Contains(lower, "2.0"):
		return "MPL-2.0"
	case strings.Contains(lower, "neither the name of") && strings.Contains(lower, "redistribution and use in source and binary forms"):
		return "BSD-3-Clause"
	case strings.Contains(lower, "redistribution and use in source and binary forms"):
		return "BSD-2-Clause"
	case strings.Contains(lower, "isc license"):
		return "ISC"
	case strings.Contains(lower, "this is free and unencumbered software released into the public domain"):
		return "Unlicense"
	default:
		return ""
	}
}

func detectLanguages(dir string) []string {
	langSet := make(map[string]struct{})

	fileMarkers := map[string]string{
		"go.mod":           "Go",
		"Cargo.toml":       "Rust",
		"pyproject.toml":   "Python",
		"requirements.txt": "Python",
		"setup.py":         "Python",
		"tsconfig.json":    "TypeScript",
		"package.json":     "JavaScript",
		"pom.xml":          "Java",
		"build.gradle":     "Java",
		"build.gradle.kts": "Kotlin",
		"Gemfile":          "Ruby",
		"composer.json":    "PHP",
		"Package.swift":    "Swift",
		"mix.exs":          "Elixir",
		"CMakeLists.txt":   "C++",
		"project.godot":    "GDScript",
	}

	for filename, lang := range fileMarkers {
		if _, err := os.Stat(filepath.Join(dir, filename)); err == nil {
			langSet[lang] = struct{}{}
		}
	}
	// If TypeScript is present alongside package.json, keep TypeScript as primary unless JS files also dominate.
	if _, hasTS := langSet["TypeScript"]; hasTS {
		delete(langSet, "JavaScript")
	}

	// Check top-level entries for common extensions if nothing matched yet.
	if len(langSet) == 0 {
		entries, err := os.ReadDir(dir)
		if err == nil {
			extMap := map[string]string{
				".go":     "Go",
				".rs":     "Rust",
				".py":     "Python",
				".ts":     "TypeScript",
				".js":     "JavaScript",
				".java":   "Java",
				".kt":     "Kotlin",
				".cs":     "C#",
				".csproj": "C#",
				".cpp":    "C++",
				".c":      "C",
				".rb":     "Ruby",
				".zig":    "Zig",
				".gd":     "GDScript",
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if lang, ok := extMap[ext]; ok {
					langSet[lang] = struct{}{}
				}
			}
		}
	}

	langs := make([]string, 0, len(langSet))
	for l := range langSet {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	return langs
}

func readFirstExisting(dir string, names []string, limit int) string {
	for _, name := range names {
		if s := readTruncated(filepath.Join(dir, name), limit); s != "" {
			return s
		}
	}
	return ""
}

func readTruncated(path string, limit int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > limit {
		data = data[:limit]
	}
	return string(data)
}

func extractGoModule(goMod string) string {
	for _, line := range strings.Split(goMod, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module "))
		}
	}
	return ""
}

func extractTomlString(content, key string) string {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `\s*=\s*"([^"]+)"`)
	m := re.FindStringSubmatch(content)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}
