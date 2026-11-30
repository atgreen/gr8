package client

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeStaticELF writes a minimal ELF executable header with no program headers, so
// it asks for no interpreter, as a statically linked gr8 doesn't.
func writeStaticELF(t *testing.T) string {
	t.Helper()
	header := elf.Header64{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Ehsize: 64,
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var image bytes.Buffer
	if err := binary.Write(&image, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gr8")
	if err := os.WriteFile(path, image.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// The Pod runs the launcher in an image with no dynamic loader, where a dynamically
// linked gr8 fails to exec as "no such file or directory" (podster-hkp2).
func TestTheLauncherMustBeStaticallyLinked(t *testing.T) {
	if err := checkStaticLauncher(writeStaticELF(t)); err != nil {
		t.Errorf("a static launcher: %v", err)
	}

	dynamic, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh to stand for a dynamically linked gr8")
	}
	file, err := elf.Open(dynamic)
	if err != nil {
		t.Skipf("/bin/sh isn't ELF: %v", err)
	}
	interpreted := false
	for _, program := range file.Progs {
		interpreted = interpreted || program.Type == elf.PT_INTERP
	}
	file.Close()
	if !interpreted {
		t.Skip("/bin/sh is statically linked here")
	}
	err = checkStaticLauncher(dynamic)
	if err == nil || !strings.Contains(err.Error(), "CGO_ENABLED=0") {
		t.Errorf("a dynamically linked launcher: got %v, want an error saying how to build gr8", err)
	}
}
