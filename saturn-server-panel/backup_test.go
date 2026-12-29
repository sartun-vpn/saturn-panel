package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupIntegrityAndRestoreDestination(t *testing.T) {
	root := t.TempDir()
	s := state{Login: "admin", Salt: []byte("at-least-16-byte-salt"), Hash: make([]byte, 32)}
	if err := atomicWrite(root, s); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup")
	if err := createBackup(root, archive); err != nil {
		t.Fatal(err)
	}
	if err := createBackup(root, archive); !os.IsExist(err) {
		t.Fatal("backup unexpectedly overwrote an existing archive", err)
	}
	if err := restoreBackup(root, archive); !os.IsExist(err) {
		t.Fatal("restore unexpectedly reused an existing directory", err)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	var b backupEnvelope
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Digest = "modified"
	forged := filepath.Join(root, "forged")
	if err := writeJSON(root, "forged", b); err != nil {
		t.Fatal(err)
	}
	if _, err := readBackup(forged); err == nil {
		t.Fatal("backup accepted a bad digest")
	}
	s.Inbounds = []inbound{{ID: "../../outside", Bind: "127.0.0.1", Host: "localhost", Port: 5432}}
	b.Data, err = json.Marshal(backupData{State: s})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b.Data)
	b.Digest = hex.EncodeToString(sum[:])
	if err := writeJSON(root, "forged", b); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "new-state")
	if err := restoreBackup(target, forged); err == nil {
		t.Fatal("backup accepted an unsafe Inbound identifier")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("invalid import created a target directory")
	}
}

func TestPruneScheduledBackupsKeepsManualImportedAndPreRestore(t *testing.T) {
	dir := t.TempDir()
	manual := "20260101T000000Z-aaaaaaaaaaaa.backup"
	imported := "20260102T000000Z-bbbbbbbbbbbb.backup"
	preRestore := "20260103T000000Z-cccccccccccc.backup"
	autoNames := []string{
		"20260104T000000Z-111111111111-auto.backup",
		"20260105T000000Z-222222222222-auto.backup",
		"20260106T000000Z-333333333333-auto.backup",
	}
	for _, name := range append([]string{manual, imported, preRestore}, autoNames...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pruneScheduledBackups(dir, 2)
	for _, keep := range []string{manual, imported, preRestore, autoNames[1], autoNames[2]} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Fatalf("expected %s to be preserved: %v", keep, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, autoNames[0])); !os.IsNotExist(err) {
		t.Fatalf("expected oldest scheduled backup %s to be pruned", autoNames[0])
	}
}

func TestValidBackupStateValidatesShareFields(t *testing.T) {
	base := func() state {
		return state{
			Login: "admin",
			Salt:  []byte("at-least-16-byte-salt"),
			Hash:  make([]byte, 32),
		}
	}
	s := base()
	s.PublicURL = "http://not-https.example.com"
	if validBackupState(s) {
		t.Fatal("accepted non-HTTPS PublicURL")
	}
	s = base()
	s.PublicURL = "https://panel.example.com/"
	if validBackupState(s) {
		t.Fatal("accepted unnormalized trailing-slash PublicURL")
	}
	s = base()
	s.ShareSecret = []byte("short")
	if validBackupState(s) {
		t.Fatal("accepted invalid ShareSecret length")
	}
	s = base()
	s.PublicURL = "https://panel.example.com"
	s.Inbounds = []inbound{{
		ID: "aaaaaaaaaaaaaaaaaaaaaaaa", Bind: "127.0.0.1", Host: "vpn.example.com", Port: 8443,
		Clients: []client{{
			Login:           "vpn-0123456789abcdef",
			Password:        "abababababababababababababababababababababababab",
			ShareGeneration: 1,
			Share:           &shareLink{Digest: strings.Repeat("a", 64), Generation: 1},
		}},
	}}
	if validBackupState(s) {
		t.Fatal("accepted active client share without 32-byte ShareSecret")
	}
	s.ShareSecret = make([]byte, 32)
	if !validBackupState(s) {
		t.Fatal("rejected valid state with active share")
	}
	s.Inbounds[0].Clients[0].Share.Generation = 2
	if validBackupState(s) {
		t.Fatal("accepted mismatched share generation")
	}
	s.Inbounds[0].Clients[0].Share = &shareLink{Digest: "bad-digest", Generation: 1}
	if validBackupState(s) {
		t.Fatal("accepted invalid share digest")
	}
}
