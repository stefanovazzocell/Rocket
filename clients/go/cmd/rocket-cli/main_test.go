package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSanitizeFilename(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"report.pdf", "report.pdf"},
		{"../../etc/passwd", "passwd"},
		{"..\\..\\secret.txt", "secret.txt"},
		{"..", "attachment"},
		{".", "attachment"},
		{"...", "attachment"},
		{".bashrc", "bashrc"},
		{"...hidden.txt", "hidden.txt"},
		{". .env", "env"},
		{"", "attachment"},
		{"/", "attachment"},
		{"a..b.txt", "a_b.txt"},
		{"evil\u202Etxt.exe", "eviltxt.exe"},
		{"bad\x00\x1fname\x7f.bin", "badname.bin"},
		{"c1\u0080\u009b\u009dname.txt", "c1name.txt"},
	}
	for _, tc := range cases {
		if got := sanitizeFilename(tc.in); got != tc.want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWriteAttachmentFileCollisionAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// First write creates report.txt.
	name1, err := writeAttachmentFile(root, "report.txt", []byte("first"), false)
	if err != nil || name1 != "report.txt" {
		t.Fatalf("first write: name=%q err=%v", name1, err)
	}
	// Second write without overwrite appends " (1)" before extension.
	name2, err := writeAttachmentFile(root, "report.txt", []byte("second"), false)
	if err != nil || name2 != "report (1).txt" {
		t.Fatalf("second write: name=%q err=%v", name2, err)
	}
	// Third write appends " (2)".
	name3, err := writeAttachmentFile(root, "report.txt", []byte("third"), false)
	if err != nil || name3 != "report (2).txt" {
		t.Fatalf("third write: name=%q err=%v", name3, err)
	}

	// Verify original file was not clobbered.
	got1, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil || string(got1) != "first" {
		t.Fatalf("original file clobbered: got %q err=%v", got1, err)
	}
	got2, err := os.ReadFile(filepath.Join(dir, "report (1).txt"))
	if err != nil || string(got2) != "second" {
		t.Fatalf("collision file mismatch: got %q err=%v", got2, err)
	}

	// With overwrite=true, report.txt is overwritten in place.
	nameOver, err := writeAttachmentFile(root, "report.txt", []byte("overwritten"), true)
	if err != nil || nameOver != "report.txt" {
		t.Fatalf("overwrite write: name=%q err=%v", nameOver, err)
	}
	gotOver, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil || string(gotOver) != "overwritten" {
		t.Fatalf("expected overwritten content, got %q err=%v", gotOver, err)
	}
}

func TestSanitizeForTerminal(t *testing.T) {
	// CSI, OSC, 8-bit C1, C0, DEL stripped.
	in := "hello \x1b[31mRED\x1b[0m \x1b]0;evil-title\x07\u009b2Jworld\x00\x07\x7f\r\n\tok"
	if got := sanitizeForTerminal(in, false); got != "hello RED worldok" {
		t.Fatalf("sanitizeForTerminal(allowNewlines=false) = %q", got)
	}
	if got := sanitizeForTerminal(in, true); got != "hello RED world\n\tok" {
		t.Fatalf("sanitizeForTerminal(allowNewlines=true) = %q", got)
	}
}

func TestDefaultInstanceIDEnv(t *testing.T) {
	t.Setenv("ROCKET_INSTANCE_ID", "  pinned.rocket.example  ")
	if got := defaultInstanceID(); got != "pinned.rocket.example" {
		t.Fatalf("defaultInstanceID() = %q, want %q", got, "pinned.rocket.example")
	}
}
