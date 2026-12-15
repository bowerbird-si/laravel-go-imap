package imap

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	mailmime "github.com/bowerbird-si/laravel-go-mail-mime"
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// Attachment represents a decoded MIME attachment or inline resource extracted from a Message
// (PHP equivalent: Webklex\PHPIMAP\Attachment).
type Attachment struct {
	PartNumber  int
	ID          string
	Hash        string
	Type        string
	ContentType string
	Disposition string
	Description string
	Name        string
	Filename    string
	Size        int64

	content []byte
	limits  Limits
	part    *mailmime.Part
}

// Content returns the decoded attachment bytes (capped by Limits.MaxAttachmentBytes).
func (a *Attachment) Content() ([]byte, error) {
	if a == nil {
		return nil, ErrMessageContentFetching
	}
	if a.content != nil {
		cp := make([]byte, len(a.content))
		copy(cp, a.content)
		return cp, nil
	}
	if a.part == nil {
		return nil, nil
	}
	data, err := a.part.BinaryContent()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	maxBytes := a.limits.withDefaults().MaxAttachmentBytes
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds limit %d", ErrAttachmentLimitExceeded, len(data), maxBytes)
	}
	return data, nil
}

// Reader returns a bounded io.Reader over the decoded attachment content.
func (a *Attachment) Reader() (io.Reader, error) {
	if a == nil {
		return nil, ErrMessageContentFetching
	}
	if a.content != nil {
		return bytes.NewReader(a.content), nil
	}
	if a.part == nil {
		return bytes.NewReader(nil), nil
	}
	r, err := a.part.BinaryContentReader()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	return io.LimitReader(r, a.limits.withDefaults().MaxAttachmentBytes+1), nil
}

// SafeFilename returns a sanitized basename guaranteed free of path separators, traversal
// segments, NUL/control bytes, bidi overrides, and reserved Windows device names.
func (a *Attachment) SafeFilename() string {
	if a == nil {
		return "attachment"
	}
	if safe := SanitizeFilename(a.Filename); safe != "" {
		return safe
	}
	if safe := SanitizeFilename(a.Name); safe != "" {
		return safe
	}
	if safe := SanitizeFilename(a.Hash); safe != "" {
		return safe
	}
	return "attachment"
}

// SanitizeFilename sanitizes an untrusted attachment filename into a safe single-segment basename.
func SanitizeFilename(name string) string {
	safe := mailmime.SanitizeFilename(name)
	for strings.Contains(safe, "..") {
		safe = strings.ReplaceAll(safe, "..", ".")
	}
	safe = strings.Trim(safe, ". ")
	return safe
}

// Save writes the attachment content safely into dir using os.OpenRoot to enforce
// directory containment and prevent path traversal or symlink escapes
// (PHP equivalent: Attachment::save($path, $filename)).
//
// If customFilename is provided, it is validated against path separators, traversal segments,
// and NUL bytes before sanitization; if omitted, SafeFilename() is used.
// Returns the full path of the written file.
func (a *Attachment) Save(dir string, customFilename ...string) (string, error) {
	if a == nil {
		return "", ErrMessageContentFetching
	}
	if dir == "" || strings.ContainsRune(dir, 0) {
		return "", fmt.Errorf("%w: target directory is invalid", ErrInvalidFilename)
	}

	var targetName string
	if len(customFilename) > 0 && customFilename[0] != "" {
		raw := customFilename[0]
		if err := validateSingleFilename(raw); err != nil {
			return "", err
		}
		targetName = SanitizeFilename(raw)
		if targetName == "" {
			return "", fmt.Errorf("%w: filename %q sanitized to empty", ErrInvalidFilename, raw)
		}
	} else {
		targetName = a.SafeFilename()
	}

	data, err := a.Content()
	if err != nil {
		return "", err
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("imap: open attachment directory: %w", err)
	}
	defer root.Close()

	f, err := root.OpenFile(targetName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("imap: create attachment file: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return "", fmt.Errorf("imap: write attachment file: %w", writeErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("imap: close attachment file: %w", closeErr)
	}

	return filepath.Join(dir, targetName), nil
}

func validateSingleFilename(name string) error {
	if strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: NUL byte in filename", ErrPathTraversal)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("%w: path separator in filename %q", ErrPathTraversal, name)
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("%w: traversal segment in filename %q", ErrPathTraversal, name)
	}
	if filepath.IsAbs(name) {
		return fmt.Errorf("%w: absolute path in filename %q", ErrPathTraversal, name)
	}
	return nil
}

// MimeType sniffs the MIME content type from the decoded bytes (PHP equivalent: Attachment::getMimeType()).
func (a *Attachment) MimeType() string {
	data, err := a.Content()
	if err != nil || len(data) == 0 {
		return a.ContentType
	}
	detected := http.DetectContentType(data)
	if mt, _, err := mime.ParseMediaType(detected); err == nil {
		return mt
	}
	return detected
}

// Extension returns the file extension derived from ContentType/MimeType or Filename
// (PHP equivalent: Attachment::getExtension()).
func (a *Attachment) Extension() string {
	if a == nil {
		return ""
	}
	if ext := filepath.Ext(a.Filename); ext != "" {
		return strings.TrimPrefix(strings.ToLower(ext), ".")
	}
	if ext := filepath.Ext(a.Name); ext != "" {
		return strings.TrimPrefix(strings.ToLower(ext), ".")
	}
	if a.ContentType != "" {
		if exts, err := mime.ExtensionsByType(a.ContentType); err == nil && len(exts) > 0 {
			return strings.TrimPrefix(strings.ToLower(exts[0]), ".")
		}
	}
	return ""
}

// ContentBase64 returns the base64-encoded attachment bytes
// (PHP equivalent: AttachmentMask::getContentBase64Encoded()).
func (a *Attachment) ContentBase64() (string, error) {
	data, err := a.Content()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

// ImageSrc returns a data URI ("data:<content-type>;base64,<data>") for embedding inline images
// (PHP equivalent: AttachmentMask::getImageSrc()).
func (a *Attachment) ImageSrc() (string, error) {
	b64, err := a.ContentBase64()
	if err != nil {
		return "", err
	}
	ct := a.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	return "data:" + ct + ";base64," + b64, nil
}

func primaryTypeName(contentType string) string {
	primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(contentType)), "/")
	switch primary {
	case "text", "multipart", "message", "application", "audio", "image", "video", "model":
		return primary
	default:
		return "other"
	}
}

func crc32cHex(data []byte) string {
	sum := crc32.Checksum(data, crc32cTable)
	return fmt.Sprintf("%08x", sum)
}
