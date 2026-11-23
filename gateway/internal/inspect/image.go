package inspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"os"

	"gateway/internal/model"
)

const (
	// MaxImageDimension caps width and height at 10,000 pixels per side.
	MaxImageDimension = 10_000
	// MaxImagePixels caps total decoded pixel count at 40 megapixels.
	MaxImagePixels int64 = 40_000_000

	jpegReencodeQuality = 90
	imageFormatJPEG     = "jpeg"
	imageFormatPNG      = "png"
)

// SanitizeImage validates JPEG/PNG dimensions via image.DecodeConfig before allocating
// full pixel buffers, refusing images exceeding 10,000 px/side or 40 MP as oversize,
// and re-encodes valid images (JPEG quality 90 or PNG) to strip EXIF and trailing EOF data.
func SanitizeImage(path string, kind model.FileType) ([]byte, string, InspectFinding, error) {
	expectedFormat, ok := expectedImageFormat(kind)
	if !ok {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    "image_unsupported_type",
			Detail:  fmt.Sprintf("unsupported image type %q", kind),
		}, fmt.Errorf("sanitize image %q: unsupported type %q", path, kind)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    "image_open_error",
			Detail:  err.Error(),
		}, fmt.Errorf("open image %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	cfg, format, err := image.DecodeConfig(f)
	if err != nil {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    "image_decode_config_failed",
			Detail:  fmt.Sprintf("invalid %s header: %v", expectedFormat, err),
		}, nil
	}
	if format != expectedFormat {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonWrongType,
			Rule:    "image_format_mismatch",
			Detail:  fmt.Sprintf("expected %s image, decoded %s", expectedFormat, format),
		}, nil
	}

	if cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    "image_invalid_dimensions",
			Detail:  fmt.Sprintf("invalid image dimensions %dx%d", cfg.Width, cfg.Height),
		}, nil
	}
	if cfg.Width > MaxImageDimension || cfg.Height > MaxImageDimension || int64(cfg.Width)*int64(cfg.Height) > MaxImagePixels {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonOversize,
			Rule:    "image_pixel_cap",
			Detail:  fmt.Sprintf("image dimensions %dx%d exceed %d px/side or %d pixel cap", cfg.Width, cfg.Height, MaxImageDimension, MaxImagePixels),
		}, nil
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonScannerError,
			Rule:    "image_seek_error",
			Detail:  err.Error(),
		}, fmt.Errorf("rewind image %q: %w", path, err)
	}

	img, err := decodeStrictImage(f, kind)
	if err != nil {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    "image_decode_failed",
			Detail:  fmt.Sprintf("decode %s image: %v", expectedFormat, err),
		}, nil
	}

	cleaned, err := encodeCleanImage(img, kind)
	if err != nil {
		return nil, "", InspectFinding{
			Blocked: true,
			Reason:  model.ReasonUnrebuildable,
			Rule:    "image_encode_failed",
			Detail:  fmt.Sprintf("re-encode %s image: %v", expectedFormat, err),
		}, fmt.Errorf("re-encode %s %q: %w", expectedFormat, path, err)
	}

	sum := sha256.Sum256(cleaned)
	return cleaned, hex.EncodeToString(sum[:]), InspectFinding{}, nil
}

func expectedImageFormat(kind model.FileType) (string, bool) {
	switch kind {
	case model.FileTypeJPEG:
		return imageFormatJPEG, true
	case model.FileTypePNG:
		return imageFormatPNG, true
	default:
		return "", false
	}
}

func decodeStrictImage(r io.Reader, kind model.FileType) (image.Image, error) {
	switch kind {
	case model.FileTypeJPEG:
		return jpeg.Decode(r)
	case model.FileTypePNG:
		return png.Decode(r)
	default:
		return nil, fmt.Errorf("unsupported image type %q", kind)
	}
}

func encodeCleanImage(img image.Image, kind model.FileType) ([]byte, error) {
	var buf bytes.Buffer
	switch kind {
	case model.FileTypeJPEG:
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: jpegReencodeQuality}); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case model.FileTypePNG:
		if err := png.Encode(&buf, img); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		return nil, fmt.Errorf("unsupported image type %q", kind)
	}
}
