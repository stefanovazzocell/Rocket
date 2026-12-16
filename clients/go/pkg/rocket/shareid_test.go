package rocket

import (
	"strings"
	"testing"
)

func TestGenerateShareID(t *testing.T) {
	id80, err := GenerateShareID80()
	if err != nil {
		t.Fatalf("GenerateShareID80: %v", err)
	}
	if len(id80) != 19 {
		t.Fatalf("expected 19 chars, got %d (%q)", len(id80), id80)
	}
	if !isCrockfordGrouped(id80) {
		t.Fatalf("generated 80-bit ID failed Crockford check: %q", id80)
	}

	id60, err := GenerateShareID60()
	if err != nil {
		t.Fatalf("GenerateShareID60: %v", err)
	}
	if len(id60) != 14 {
		t.Fatalf("expected 14 chars, got %d (%q)", len(id60), id60)
	}
	if !isCrockfordGrouped(id60) {
		t.Fatalf("generated 60-bit ID failed Crockford check: %q", id60)
	}
}

func TestNormalizeShareID(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{
			name: "crockford 80-bit folds o/i/l and case",
			in:   "  abco-efgi-jklm-npqr  ",
			want: "ABC0-EFG1-JK1M-NPQR",
		},
		{
			name: "crockford 60-bit folds o/i/l and case",
			in:   "oila-bcde-fghj",
			want: "011A-BCDE-FGHJ",
		},
		{
			name: "grouped with u/U is NOT crockford folded",
			in:   "abcu-defg-hjkm-npqr",
			want: "abcu-defg-hjkm-npqr",
		},
		{
			name: "custom passphrase with RFC 3986 unreserved chars kept verbatim",
			in:   "  My_Custom.Passphrase~2026-ok  ",
			want: "My_Custom.Passphrase~2026-ok",
		},
		{
			name:    "non-unreserved ASCII rejected (bang)",
			in:      "My-Custom-Passphrase!",
			wantErr: true,
		},
		{
			name:    "non-unreserved ASCII rejected (space)",
			in:      "hello world",
			wantErr: true,
		},
		{
			name:    "non-unreserved ASCII rejected (slash/query/percent)",
			in:      "foo/bar?x=1%20",
			wantErr: true,
		},
		{
			name:    "non-ASCII UTF-8 rejected",
			in:      "café-1234",
			wantErr: true,
		},
		{
			name: "min 4 bytes accepted",
			in:   "abcd",
			want: "abcd",
		},
		{
			name:    "too short rejected",
			in:      "abc",
			wantErr: true,
		},
		{
			name: "max 256 bytes accepted",
			in:   strings.Repeat("a", 256),
			want: strings.Repeat("a", 256),
		},
		{
			name:    "257 bytes rejected",
			in:      strings.Repeat("a", 257),
			wantErr: true,
		},
		{
			name:    "invalid UTF-8 rejected",
			in:      "\xff\xfe\xfd\xfc",
			wantErr: true,
		},
		{
			name:    "non-ASCII Unicode whitespace not trimmed and rejected",
			in:      "\u00a0abcd-efgh-jklm-npqr\u00a0",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeShareID(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
