package replay

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"testing"
	"time"
)

var archiveTime = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func archiveFixture(t *testing.T) ([]byte, []Entry) {
	t.Helper()
	requestBody := []byte(`{"token":"session-secret"}`)
	good := []byte("POST /private HTTP/1.1\r\n" +
		"Host: app.example.test\r\n" +
		"Authorization: Bearer session-secret\r\n" +
		"Cookie: sid=cookie-secret\r\n" +
		"Content-Type: application/json\r\n" +
		"\r\n")
	good = append(good, requestBody...)
	bad := []byte("GET /lost HTTP/1.1\r\n\r\n")
	entries := Prepare([]Request{
		{ID: "binding-42", Scheme: "https", Packet: good},
		{ID: "binding-43", Packet: bad}, // no Host -> skipped
	})
	archive, err := Archive(entries, archiveTime)
	if err != nil {
		t.Fatal(err)
	}
	return archive, entries
}

// TestArchivePackagesRequestsManifestAndReadme mirrors the reference test:
// the zip keeps captured credentials and body bytes verbatim (no redaction),
// describes the exported evidence in manifest.json, and carries usage notes
// in README.txt.
func TestArchivePackagesRequestsManifestAndReadme(t *testing.T) {
	archiveBytes, _ := archiveFixture(t)
	reader, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte, len(reader.File))
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		contents, readErr := io.ReadAll(rc)
		closeErr := rc.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read %s: %v", file.Name, readErr)
		}
		files[file.Name] = contents
	}
	request := files["requests/001-binding-42-request.http"]
	if request == nil {
		t.Fatalf("request file missing: %v", fileNames(reader))
	}
	if !bytes.Contains(request, []byte("Authorization: Bearer session-secret")) ||
		!bytes.Contains(request, []byte("Cookie: sid=cookie-secret")) ||
		!bytes.Contains(request, []byte(`{"token":"session-secret"}`)) ||
		bytes.Contains(request, []byte("[REDACTED]")) {
		t.Fatalf("archive did not preserve captured values: %q", request)
	}
	for _, name := range fileNames(reader) {
		if name == "README.txt" || name == "manifest.json" || name == "requests/001-binding-42-request.http" {
			continue
		}
		t.Fatalf("unexpected file in archive: %s", name)
	}

	var manifest struct {
		Version     int               `json:"version"`
		GeneratedAt time.Time         `json:"generated_at"`
		Entries     []manifestItem    `json:"entries"`
		Skipped     []manifestSkipped `json:"skipped"`
	}
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256([]byte(`{"token":"session-secret"}`))
	if manifest.Version != 1 || !manifest.GeneratedAt.Equal(archiveTime) || len(manifest.Entries) != 1 {
		t.Fatalf("manifest header is wrong: %+v", manifest)
	}
	item := manifest.Entries[0]
	if item.ID != "binding-42" || item.Method != "POST" || item.Target != "/private" ||
		item.Host != "app.example.test" || item.RequestFile != "requests/001-binding-42-request.http" ||
		item.RequestBodySHA256 != hex.EncodeToString(wantSHA[:]) || item.Scheme != "https" {
		t.Fatalf("manifest entry does not describe the exported evidence: %+v", item)
	}
	if len(manifest.Skipped) != 1 || manifest.Skipped[0].ID != "binding-43" || manifest.Skipped[0].Reason == "" {
		t.Fatalf("skipped entries are not listed with a reason: %+v", manifest.Skipped)
	}
	readme := files["README.txt"]
	if !bytes.Contains(readme, []byte("不做脱敏")) || !bytes.Contains(readme, []byte("Burp Suite Repeater")) {
		t.Fatalf("package usage and retention notes are missing: %q", readme)
	}
}

// TestArchiveRecordsEmptySchemeVerbatim guards the manifest rule: a request
// whose scheme the caller left unknown is recorded as an empty string, not
// filled with the script's http default.
func TestArchiveRecordsEmptySchemeVerbatim(t *testing.T) {
	packet := []byte("GET /a HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	entries := Prepare([]Request{{ID: "unknown", Packet: packet}})
	archiveBytes, err := Archive(entries, archiveTime)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		t.Fatal(err)
	}
	file, err := reader.Open("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	contents, err := io.ReadAll(file)
	if err != nil || file.Close() != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Entries []manifestItem `json:"entries"`
	}
	if err := json.Unmarshal(contents, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Entries) != 1 || parsed.Entries[0].Scheme != "" {
		t.Fatalf("empty scheme was not recorded verbatim: %+v", parsed.Entries)
	}
}

// TestArchiveRejectsWhenNothingGenerated guards the stop line: with no
// generated request the archive is not produced at all, not an empty shell.
func TestArchiveRejectsWhenNothingGenerated(t *testing.T) {
	entries := Prepare([]Request{{ID: "broken", Packet: []byte("GET /x HTTP/1.1\r\n\r\n")}})
	if _, err := Archive(entries, archiveTime); err == nil {
		t.Fatal("archive was built from zero generated requests")
	}
	if _, err := Archive(nil, archiveTime); err == nil {
		t.Fatal("archive was built from an empty entry list")
	}
}

// TestArchiveIsDeterministicForSameInputAndTime guards purity: the same
// entries and the same timestamp produce byte-identical archives, so callers
// can re-render without drift.
func TestArchiveIsDeterministicForSameInputAndTime(t *testing.T) {
	first, _ := archiveFixture(t)
	second, _ := archiveFixture(t)
	if !bytes.Equal(first, second) {
		t.Fatal("same input produced different archive bytes")
	}
}

func fileNames(reader *zip.Reader) []string {
	names := make([]string, 0, len(reader.File))
	for _, file := range reader.File {
		names = append(names, file.Name)
	}
	return names
}
