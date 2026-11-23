package inspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"gateway/internal/model"
)

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildSampleImage(width, height int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{
				R: uint8((x * 31) % 255),
				G: uint8((y * 47) % 255),
				B: 180,
				A: 255,
			})
		}
	}
	return img
}

func makeJPEGWithEXIFAndTrailing(t *testing.T, img image.Image, exifMarker, trailing []byte) []byte {
	t.Helper()
	var base bytes.Buffer
	if err := jpeg.Encode(&base, img, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	raw := base.Bytes()
	if len(raw) < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
		t.Fatalf("unexpected jpeg SOI header")
	}

	app1Len := len(exifMarker) + 2
	var out bytes.Buffer
	out.Write(raw[:2]) // SOI
	out.Write([]byte{0xFF, 0xE1, byte(app1Len >> 8), byte(app1Len)})
	out.Write(exifMarker)
	out.Write(raw[2:])
	out.Write(trailing)
	return out.Bytes()
}

func makePNGChunk(chunkType string, payload []byte) []byte {
	var chunk bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	chunk.Write(lenBuf[:])
	chunk.WriteString(chunkType)
	chunk.Write(payload)

	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(chunkType))
	_, _ = crc.Write(payload)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
	chunk.Write(crcBuf[:])
	return chunk.Bytes()
}

func makePNGWithEXIFAndTrailing(t *testing.T, img image.Image, exifPayload, textPayload, trailing []byte) []byte {
	t.Helper()
	var base bytes.Buffer
	if err := png.Encode(&base, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	raw := base.Bytes()
	const iendTotalBytes = 12
	if len(raw) < iendTotalBytes {
		t.Fatalf("unexpected short png")
	}

	var out bytes.Buffer
	out.Write(raw[:len(raw)-iendTotalBytes])
	out.Write(makePNGChunk("eXIf", exifPayload))
	out.Write(makePNGChunk("tEXt", textPayload))
	out.Write(raw[len(raw)-iendTotalBytes:])
	out.Write(trailing)
	return out.Bytes()
}

func makeHeaderOnlyPNG(width, height uint32) []byte {
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 2 // RGB color type

	var out bytes.Buffer
	out.Write([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})
	out.Write(makePNGChunk("IHDR", ihdr[:]))
	// Deliberately omit IDAT so Decode would fail with EOF if reached before DecodeConfig cap check.
	return out.Bytes()
}

func makePatchedSOF0JPEG(t *testing.T, width, height uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, buildSampleImage(1, 1), &jpeg.Options{Quality: 75}); err != nil {
		t.Fatalf("encode 1x1 jpeg: %v", err)
	}
	raw := buf.Bytes()
	for i := 0; i+8 < len(raw); i++ {
		if raw[i] == 0xFF && raw[i+1] == 0xC0 {
			// SOF0 layout: FF C0 [lenHi lenLo] [precision] [heightHi heightLo] [widthHi widthLo]
			binary.BigEndian.PutUint16(raw[i+5:i+7], height)
			binary.BigEndian.PutUint16(raw[i+7:i+9], width)
			return raw
		}
	}
	t.Fatalf("SOF0 marker not found in encoded 1x1 jpeg")
	return nil
}

func TestImageReencodeStripsTrailingAndEXIF(t *testing.T) {
	const width, height = 16, 12
	src := buildSampleImage(width, height)

	t.Run("jpeg_strips_exif_and_trailing_eof", func(t *testing.T) {
		exifPayload := []byte("Exif\x00\x00MM\x00*SECRET_EXIF_AUTHOR_TAG")
		trailingPayload := []byte("TRAILING_PAYLOAD_AFTER_JPEG_EOI")
		dirtyBytes := makeJPEGWithEXIFAndTrailing(t, src, exifPayload, trailingPayload)

		imgPath := filepath.Join(t.TempDir(), "dirty.jpg")
		if err := os.WriteFile(imgPath, dirtyBytes, 0o600); err != nil {
			t.Fatalf("write dirty jpeg: %v", err)
		}
		originalSHA := sha256HexBytes(dirtyBytes)

		cleaned, deliveredSHA, finding, err := SanitizeImage(imgPath, model.FileTypeJPEG)
		if err != nil {
			t.Fatalf("SanitizeImage(jpeg) error: %v", err)
		}
		if finding.Blocked || finding.Reason != model.ReasonNone {
			t.Fatalf("SanitizeImage(jpeg) blocked=%v reason=%q, want clean", finding.Blocked, finding.Reason)
		}
		if len(cleaned) == 0 {
			t.Fatalf("SanitizeImage(jpeg) returned empty cleaned slice")
		}
		if deliveredSHA == originalSHA {
			t.Fatalf("delivered SHA-256 %s matched dirty original SHA-256", deliveredSHA)
		}
		if deliveredSHA != sha256HexBytes(cleaned) {
			t.Fatalf("delivered SHA-256 %s != actual cleaned SHA-256 %s", deliveredSHA, sha256HexBytes(cleaned))
		}
		if bytes.Contains(cleaned, []byte("SECRET_EXIF_AUTHOR_TAG")) || bytes.Contains(cleaned, []byte("Exif\x00\x00")) {
			t.Fatalf("cleaned JPEG still contains EXIF payload")
		}
		if bytes.Contains(cleaned, trailingPayload) {
			t.Fatalf("cleaned JPEG still contains trailing EOF payload")
		}

		cfg, format, err := image.DecodeConfig(bytes.NewReader(cleaned))
		if err != nil {
			t.Fatalf("DecodeConfig(cleaned jpeg): %v", err)
		}
		if format != "jpeg" || cfg.Width != width || cfg.Height != height {
			t.Fatalf("cleaned jpeg format=%q dims=%dx%d, want jpeg %dx%d", format, cfg.Width, cfg.Height, width, height)
		}
		if _, err := jpeg.Decode(bytes.NewReader(cleaned)); err != nil {
			t.Fatalf("jpeg.Decode(cleaned) failed: %v", err)
		}
	})

	t.Run("png_strips_exif_text_and_trailing_iend", func(t *testing.T) {
		exifPayload := []byte("MM\x00*SECRET_PNG_EXIF_DATA")
		textPayload := []byte("Comment\x00SECRET_PNG_COMMENT_METADATA")
		trailingPayload := []byte("TRAILING_PAYLOAD_AFTER_PNG_IEND")
		dirtyBytes := makePNGWithEXIFAndTrailing(t, src, exifPayload, textPayload, trailingPayload)

		imgPath := filepath.Join(t.TempDir(), "dirty.png")
		if err := os.WriteFile(imgPath, dirtyBytes, 0o600); err != nil {
			t.Fatalf("write dirty png: %v", err)
		}
		originalSHA := sha256HexBytes(dirtyBytes)

		cleaned, deliveredSHA, finding, err := SanitizeImage(imgPath, model.FileTypePNG)
		if err != nil {
			t.Fatalf("SanitizeImage(png) error: %v", err)
		}
		if finding.Blocked || finding.Reason != model.ReasonNone {
			t.Fatalf("SanitizeImage(png) blocked=%v reason=%q, want clean", finding.Blocked, finding.Reason)
		}
		if len(cleaned) == 0 {
			t.Fatalf("SanitizeImage(png) returned empty cleaned slice")
		}
		if deliveredSHA == originalSHA {
			t.Fatalf("delivered SHA-256 %s matched dirty original SHA-256", deliveredSHA)
		}
		if deliveredSHA != sha256HexBytes(cleaned) {
			t.Fatalf("delivered SHA-256 %s != actual cleaned SHA-256 %s", deliveredSHA, sha256HexBytes(cleaned))
		}
		if bytes.Contains(cleaned, []byte("SECRET_PNG_EXIF_DATA")) || bytes.Contains(cleaned, []byte("SECRET_PNG_COMMENT_METADATA")) {
			t.Fatalf("cleaned PNG still contains EXIF or tEXt metadata")
		}
		if bytes.Contains(cleaned, trailingPayload) {
			t.Fatalf("cleaned PNG still contains trailing IEND payload")
		}

		cfg, format, err := image.DecodeConfig(bytes.NewReader(cleaned))
		if err != nil {
			t.Fatalf("DecodeConfig(cleaned png): %v", err)
		}
		if format != "png" || cfg.Width != width || cfg.Height != height {
			t.Fatalf("cleaned png format=%q dims=%dx%d, want png %dx%d", format, cfg.Width, cfg.Height, width, height)
		}
		if _, err := png.Decode(bytes.NewReader(cleaned)); err != nil {
			t.Fatalf("png.Decode(cleaned) failed: %v", err)
		}
	})
}

func TestImagePixelBombRefused(t *testing.T) {
	cases := []struct {
		name string
		kind model.FileType
		data []byte
	}{
		{
			name: "png_width_10001x1",
			kind: model.FileTypePNG,
			data: makeHeaderOnlyPNG(10001, 1),
		},
		{
			name: "png_height_1x10001",
			kind: model.FileTypePNG,
			data: makeHeaderOnlyPNG(1, 10001),
		},
		{
			name: "png_megapixel_8000x6000",
			kind: model.FileTypePNG,
			data: makeHeaderOnlyPNG(8000, 6000),
		},
		{
			name: "jpeg_width_10001x1",
			kind: model.FileTypeJPEG,
			data: makePatchedSOF0JPEG(t, 10001, 1),
		},
		{
			name: "jpeg_megapixel_8000x6000",
			kind: model.FileTypeJPEG,
			data: makePatchedSOF0JPEG(t, 8000, 6000),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bombPath := filepath.Join(t.TempDir(), tc.name)
			if err := os.WriteFile(bombPath, tc.data, 0o600); err != nil {
				t.Fatalf("write pixel bomb fixture: %v", err)
			}

			cleaned, sha, finding, err := SanitizeImage(bombPath, tc.kind)
			if err != nil {
				t.Fatalf("SanitizeImage(%s) unexpected error: %v", tc.name, err)
			}
			if !finding.Blocked {
				t.Fatalf("SanitizeImage(%s) Blocked=false, want true", tc.name)
			}
			if finding.Reason != model.ReasonOversize {
				t.Fatalf("SanitizeImage(%s) Reason=%q, want %q (rule=%q, detail=%q)",
					tc.name, finding.Reason, model.ReasonOversize, finding.Rule, finding.Detail)
			}
			if len(cleaned) != 0 || sha != "" {
				t.Fatalf("SanitizeImage(%s) returned non-empty output (%d bytes, sha=%q) on blocked pixel bomb",
					tc.name, len(cleaned), sha)
			}
		})
	}
}
