package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/stefanovazzoler/rocket/clients/go/pkg/rocket"
)

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ", ") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: rocket-cli <command> [flags]

Commands:
  create   Create an encrypted URL or message+attachments share
  get      Fetch and decrypt a share
  delete   Delete a share

Run "rocket-cli <command> -h" for command-specific flags.
`)
}

func defaultServer() string {
	if s := os.Getenv("ROCKET_SERVER"); s != "" {
		return s
	}
	return "http://localhost:8080"
}

func defaultInstanceID() string {
	return strings.TrimSpace(os.Getenv("ROCKET_INSTANCE_ID"))
}

func sanitizeFilename(name string) string {
	// Strip any path prefix using both Unix and Windows separators.
	if idx := strings.LastIndexAny(name, "/\\"); idx >= 0 {
		name = name[idx+1:]
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		if r == 0x200E || r == 0x200F || r == 0x061C ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) {
			continue
		}
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(b.String())
	for {
		trimmed := strings.TrimSpace(strings.TrimLeft(clean, "."))
		if trimmed == clean {
			break
		}
		clean = trimmed
	}
	if clean == "" || clean == "." || clean == ".." {
		return "attachment"
	}
	for strings.Contains(clean, "..") {
		clean = strings.ReplaceAll(clean, "..", "_")
	}
	return clean
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// sanitizeForTerminal strips ANSI escape sequences (CSI/OSC/ESC) and C0/C1 control
// characters from untrusted strings before printing to an interactive terminal.
func sanitizeForTerminal(s string, allowNewlines bool) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		// 7-bit ESC sequences.
		if r == 0x1B {
			if i+1 < len(runes) {
				next := runes[i+1]
				switch next {
				case '[': // CSI: ESC [ ... 0x40..0x7E
					i += 2
					for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7E) {
						i++
					}
					continue
				case ']': // OSC: ESC ] ... BEL or ST (ESC \)
					i += 2
					for i < len(runes) {
						if runes[i] == 0x07 {
							break
						}
						if runes[i] == 0x1B && i+1 < len(runes) && runes[i+1] == '\\' {
							i++
							break
						}
						i++
					}
					continue
				default:
					i++ // skip 2-byte ESC sequence
					continue
				}
			}
			continue
		}
		// 8-bit CSI (0x9B).
		if r == 0x9B {
			i++
			for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7E) {
				i++
			}
			continue
		}
		// 8-bit OSC (0x9D).
		if r == 0x9D {
			i++
			for i < len(runes) && runes[i] != 0x07 && runes[i] != 0x9C {
				i++
			}
			continue
		}
		if r < 0x20 {
			if allowNewlines && (r == '\n' || r == '\t') {
				b.WriteRune(r)
			}
			continue
		}
		if r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func writeAttachmentFile(root *os.Root, safeName string, data []byte, overwrite bool) (string, error) {
	if overwrite {
		if err := root.WriteFile(safeName, data, 0o600); err != nil {
			return "", err
		}
		return safeName, nil
	}

	ext := filepath.Ext(safeName)
	stem := strings.TrimSuffix(safeName, ext)
	for i := 0; ; i++ {
		candidate := safeName
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		f, err := root.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		_, wErr := f.Write(data)
		cErr := f.Close()
		if wErr != nil {
			_ = root.Remove(candidate)
			return "", wErr
		}
		if cErr != nil {
			return "", cErr
		}
		return candidate, nil
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "create":
		err = runCreate(ctx, args)
	case "get":
		err = runGet(ctx, args)
	case "delete":
		err = runDelete(ctx, args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runCreate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "Rocket server base URL")
	instanceID := fs.String("instance-id", defaultInstanceID(), "Expected server instance_id (or ROCKET_INSTANCE_ID env)")
	ns := fs.String("ns", rocket.DefaultNamespace, "Namespace")
	shareID := fs.String("id", "", "Custom share ID (auto-generated 80-bit Crockford Base32 if empty)")
	urlVal := fs.String("url", "", "URL to share (Type 1)")
	msgVal := fs.String("msg", "", "Message text to share (Type 2)")
	ttl := fs.Int64("ttl", 0, "TTL in seconds (0 uses namespace default)")
	var files stringSlice
	fs.Var(&files, "file", "Attachment file path (repeatable, Type 2)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var env rocket.Envelope
	if *urlVal != "" {
		if *msgVal != "" || len(files) > 0 {
			return fmt.Errorf("-url cannot be combined with -msg or -file")
		}
		env = rocket.Envelope{
			Type: rocket.EnvelopeTypeURL,
			URL:  *urlVal,
		}
	} else {
		if *msgVal == "" && len(files) == 0 {
			return fmt.Errorf("specify -url or at least one of -msg / -file")
		}
		var atts []rocket.Attachment
		for _, path := range files {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			atts = append(atts, rocket.Attachment{
				Name: filepath.Base(path),
				Data: data,
			})
		}
		env = rocket.Envelope{
			Type:        rocket.EnvelopeTypeMessage,
			Message:     *msgVal,
			Attachments: atts,
		}
	}

	client := rocket.NewClient(*server)
	client.ExpectedInstanceID = *instanceID
	id, exp, err := client.CreateEnvelope(ctx, *ns, *shareID, env, *ttl)
	if err != nil {
		return err
	}
	fmt.Printf("Share ID:   %s\n", id)
	if exp > 0 {
		fmt.Printf("Expires At: %d\n", exp)
	}
	return nil
}

func runGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "Rocket server base URL")
	instanceID := fs.String("instance-id", defaultInstanceID(), "Expected server instance_id (or ROCKET_INSTANCE_ID env)")
	ns := fs.String("ns", rocket.DefaultNamespace, "Namespace")
	shareID := fs.String("id", "", "Share ID (required)")
	outDir := fs.String("out-dir", "", "Directory to write attachments (prints summary if empty)")
	overwrite := fs.Bool("overwrite", false, "Overwrite existing files in -out-dir")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *shareID == "" {
		return fmt.Errorf("-id is required")
	}

	client := rocket.NewClient(*server)
	client.ExpectedInstanceID = *instanceID
	env, err := client.GetEnvelope(ctx, *ns, *shareID)
	if err != nil {
		return err
	}

	tty := isTerminal(os.Stdout)

	switch env.Type {
	case rocket.EnvelopeTypeURL:
		outURL := env.URL
		if tty {
			outURL = sanitizeForTerminal(outURL, false)
		}
		fmt.Printf("Type: URL\nURL:  %s\n", outURL)
	case rocket.EnvelopeTypeMessage:
		fmt.Printf("Type: Message\n")
		if env.Message != "" {
			outMsg := env.Message
			if tty {
				outMsg = sanitizeForTerminal(outMsg, true)
			}
			fmt.Printf("Message:\n%s\n", outMsg)
		}
		if len(env.Attachments) > 0 {
			fmt.Printf("Attachments (%d):\n", len(env.Attachments))
			var root *os.Root
			if *outDir != "" {
				if err := os.MkdirAll(*outDir, 0o755); err != nil {
					return err
				}
				root, err = os.OpenRoot(*outDir)
				if err != nil {
					return err
				}
				defer root.Close()
			}
			for _, att := range env.Attachments {
				safeName := sanitizeFilename(att.Name)
				writtenName := safeName
				if root != nil {
					writtenName, err = writeAttachmentFile(root, safeName, att.Data, *overwrite)
					if err != nil {
						return err
					}
				}
				displayName := writtenName
				if tty {
					displayName = sanitizeForTerminal(displayName, false)
				}
				fmt.Printf("  - %s (%d bytes)\n", displayName, len(att.Data))
			}
		}
	}
	return nil
}

func runDelete(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	server := fs.String("server", defaultServer(), "Rocket server base URL")
	instanceID := fs.String("instance-id", defaultInstanceID(), "Expected server instance_id (or ROCKET_INSTANCE_ID env)")
	ns := fs.String("ns", rocket.DefaultNamespace, "Namespace")
	shareID := fs.String("id", "", "Share ID (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *shareID == "" {
		return fmt.Errorf("-id is required")
	}

	client := rocket.NewClient(*server)
	client.ExpectedInstanceID = *instanceID
	if err := client.DeleteShare(ctx, *ns, *shareID); err != nil {
		return err
	}
	fmt.Println("Deleted.")
	return nil
}
