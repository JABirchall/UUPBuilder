package worker

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"uupbuilder/internal/engine/output"
	"uupbuilder/internal/jobstore"
	"uupbuilder/internal/planner"
	platform "uupbuilder/internal/platform/windows"
)

func TestPublicationInputsDoNotStageAnotherISO(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := jobstore.Create(root, "iso-copy-test", clearMounts{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	intent := jobstore.MutationIntent{JobID: "iso-copy-test", PlanDigest: strings.Repeat("a", 64), ConfigDigest: strings.Repeat("b", 64), StageID: string(planner.MasterISO), OwnedPaths: []string{"result.json", "image.iso"}}
	tx, err := store.Begin(ctx, intent)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := writeStageResult(Stage{Transaction: tx}, output.PreparedISO{}, "prepared-iso")
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("committed ISO bytes")
	f, err := tx.OpenFile("image.iso", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.Write(data)
	if closeErr := f.Close(); writeErr != nil || closeErr != nil {
		t.Fatal(writeErr, closeErr)
	}
	image := jobstore.OutputIdentity{Path: "image.iso", Role: "local-iso", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	if err := tx.Commit(ctx, []jobstore.OutputIdentity{prepared, image}); err != nil {
		t.Fatal(err)
	}
	live, err := store.InspectRecovery(ctx, intent.JobID)
	if err != nil || len(live.Checkpoints) != 1 || !live.Checkpoints[0].Valid {
		t.Fatalf("master checkpoint not valid: %+v, %v", live, err)
	}
	cp := live.Checkpoints[0].Checkpoint
	intent.StageID = string(planner.PublishISO)
	intent.OwnedPaths = []string{"result.json"}
	intent.Predecessors = []jobstore.PredecessorIdentity{{StageID: cp.Intent.StageID, Digest: cp.Digest}}
	tx, err = store.Begin(ctx, intent)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := platform.CreateWorkspace(root, "iso-copy-native")
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Close()
	p := CheckpointPipeline{Workspace: workspace}
	input, err := p.PublicationInputs(ctx, Stage{Transaction: tx, Predecessors: []jobstore.Checkpoint{cp}})
	if err != nil {
		t.Fatal(err)
	}
	defer input.ISO.Close()
	got, err := io.ReadAll(input.ISO)
	if err != nil || string(got) != string(data) {
		t.Fatalf("publication source = %q, %v; want %q", got, err, data)
	}
	entries, err := os.ReadDir(workspace.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("reading the committed ISO created extra native scratch: %s", entry.Name())
		}
	}
}
