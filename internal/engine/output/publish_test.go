package output

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This fixture exercises publication after verification, not ISO parsing.
func publicationFixture(t *testing.T) VerifiedArtifact {
	t.Helper()
	p := filepath.Join(t.TempDir(), "verified.iso")
	b := []byte("independently verified ISO fixture bytes")
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return VerifiedArtifact{&verifiedState{path: p, size: int64(len(b)), sha256: hex.EncodeToString(h[:]), planDigest: strings.Repeat("a", 64)}}
}

func TestPublishCopiesAndDigestsDestinationWithoutOverwrite(t *testing.T) {
	v := publicationFixture(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Windows.iso"), []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := Publish(context.Background(), v, dir, "Windows.iso")
	if err != nil {
		t.Fatal(err)
	}
	if a.Path == filepath.Join(dir, "Windows.iso") || a.SHA256 != v.state.sha256 || a.Size != v.state.size || a.PlanDigest != v.state.planDigest {
		t.Fatalf("wrong artifact: %+v", a)
	}
	for _, p := range []string{a.Path, a.VerificationPath, a.ReportPath, v.state.path} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "Windows.iso"))
	if string(b) != "unrelated" {
		t.Fatal("overwrote collision")
	}
	b, _ = os.ReadFile(a.VerificationPath)
	if !strings.Contains(string(b), a.SHA256) {
		t.Fatal("checksum missing")
	}
	b, _ = os.ReadFile(a.ReportPath)
	if !strings.Contains(string(b), "excluded") {
		t.Fatal("excluded checks missing")
	}
}

func TestPublishRejectsChangedBytesAndRetainsLocalISO(t *testing.T) {
	v := publicationFixture(t)
	if err := os.WriteFile(v.state.path, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := Publish(context.Background(), v, dir, "Windows.iso"); err == nil {
		t.Fatal("changed verified file published")
	}
	if _, err := os.Stat(v.state.path); err != nil {
		t.Fatal("local ISO removed")
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 0 {
		t.Fatal("failed publication left output")
	}
}

func TestPublishRejectsZeroTokenAndUnsafeFilename(t *testing.T) {
	for _, name := range []string{"../escape.iso", "C:\\escape.iso", "Windows.iso:other", "", "Windows.wim"} {
		if _, err := Publish(context.Background(), publicationFixture(t), t.TempDir(), name); err == nil {
			t.Fatalf("unsafe name accepted: %s", name)
		}
	}
	if _, err := Publish(context.Background(), VerifiedArtifact{}, t.TempDir(), "Windows.iso"); err == nil {
		t.Fatal("zero verification token accepted")
	}
}

func TestPublishSidecarCollisionAndWriteFailureRetainSource(t *testing.T) {
	v := publicationFixture(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Windows.iso.report.json"), []byte("unrelated report"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := Publish(context.Background(), v, dir, "Windows.iso")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(a.Path) != "Windows (1).iso" {
		t.Fatalf("sidecar collision ignored: %s", a.Path)
	}
	if _, err = Publish(context.Background(), v, filepath.Join(dir, "missing-directory"), "Windows.iso"); err == nil {
		t.Fatal("destination write failure ignored")
	}
	if _, err = os.Stat(v.state.path); err != nil {
		t.Fatal("verified source removed after destination failure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Publish(ctx, v, dir, "cancelled.iso"); err == nil {
		t.Fatal("cancelled copy accepted")
	}
}

func TestPublishVerifiedFromUsesOnlyTheVerifiedStream(t *testing.T) {
	ctx := context.Background()
	v := publicationFixture(t)
	data, err := os.ReadFile(v.state.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(v.state.path); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p, err := PublishVerifiedFrom(ctx, v, bytes.NewReader(data), dir, "Windows.iso")
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Artifact(ctx, v.state.planDigest, v.state.source)
	if err != nil || a.Path != filepath.Join(dir, "Windows.iso") || a.SHA256 != v.state.sha256 || a.Size != v.state.size {
		t.Fatalf("wrong publication: %+v, %v", a, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("want one ISO and two sidecars, got %v, %v", entries, err)
	}
}

func TestPublishVerifiedFromRemovesPartialOutputOnByteMismatch(t *testing.T) {
	v := publicationFixture(t)
	data, err := os.ReadFile(v.state.path)
	if err != nil {
		t.Fatal(err)
	}
	wrong := bytes.Clone(data)
	wrong[0] ^= 1
	for name, input := range map[string][]byte{"different bytes": wrong, "short": data[1:], "long": append(bytes.Clone(data), 0)} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := PublishVerifiedFrom(context.Background(), v, bytes.NewReader(input), dir, "Windows.iso"); !errors.Is(err, ErrVerification) {
				t.Fatalf("want verification failure, got %v", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed publication left output: %v, %v", entries, err)
			}
		})
	}
}

func TestPublishVerifiedFromCleansUpOnCancellationDuringCopy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v := publicationFixture(t)
	data, err := os.ReadFile(v.state.path)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	const name = "Windows.iso"
	var partialSize int64
	src := io.MultiReader(bytes.NewReader(data[:1]), readFunc(func([]byte) (int, error) {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			return 0, err
		}
		partialSize = st.Size()
		cancel()
		return 0, ctx.Err()
	}))
	if _, err := PublishVerifiedFrom(ctx, v, src, dir, name); !errors.Is(err, context.Canceled) || partialSize != 1 {
		t.Fatalf("want cancellation after a partial write, got size %d, %v", partialSize, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("cancelled publication left output: %v, %v", entries, err)
	}
	got, err := os.ReadFile(v.state.path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("verified local ISO changed on cancellation: %v", err)
	}
}

type readFunc func([]byte) (int, error)

func (r readFunc) Read(p []byte) (int, error) { return r(p) }
