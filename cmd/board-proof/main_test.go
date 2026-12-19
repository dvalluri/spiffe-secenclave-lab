// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This stand-in exercises the verifier and its state handling only. The
// firmware's derivations and ELS permissions require a physical board.
func testSigner(t *testing.T) func(request) (response, error) {
	t.Helper()
	var wrapped blob
	rand.Read(wrapped[:])
	var keys [2]*ecdsa.PrivateKey
	for i := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	return func(req request) (response, error) {
		reply := response{Wrapped: wrapped}
		for i, key := range keys {
			pub, err := key.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			copy(reply.Results[i].Key[:], pub[1:])
			r, s, err := ecdsa.Sign(rand.Reader, key, req.Digests[i][:])
			if err != nil {
				t.Fatal(err)
			}
			r.FillBytes(reply.Results[i].Signature[:32])
			s.FillBytes(reply.Results[i].Signature[32:])
		}
		return reply, nil
	}
}

func TestSignDigest(t *testing.T) {
	sign := testSigner(t)
	initial, _ := sign(request{})
	state := pins{Keys: [2]publicKey{initial.Results[0].Key, initial.Results[1].Key}}
	path := filepath.Join(t.TempDir(), "proof.pins")
	if err := ensurePublic(path, state); err != nil {
		t.Fatal(err)
	}
	keys, err := state.publicKeys()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("lab test"))
	for i, command := range []uint32{signFirst, signSecond} {
		args := []string{"--generation", strconv.Itoa(i + 1), "--pins", path}
		want := request{Command: command}
		want.Expected[i], want.Digests[i] = state.Keys[i], digest
		reply, _ := sign(want)
		reply.Wrapped, reply.Results[1-i] = blob{}, proof{}
		reply.Storage.Copies = [2]uint32{record, record}
		var out bytes.Buffer
		exchange := func(req request) (response, error) {
			if req != want {
				t.Fatal("request must contain only the selected digest and pin")
			}
			return reply, nil
		}
		if err := signDigest(args, bytes.NewReader(digest[:]), &out, exchange); err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(keys[i], digest[:], out.Bytes()) || ecdsa.VerifyASN1(keys[1-i], digest[:], out.Bytes()) {
			t.Fatal("expected one DER signature for the exact input digest and key")
		}
		out.Reset()
		good := reply
		for _, mutate := range []func(*response){
			func(r *response) { r.Results[i].Signature[0] ^= 1 },
			func(r *response) { r.Results[i].Key = state.Keys[1-i] },
			func(r *response) { r.Results[1-i] = r.Results[i] },
			func(r *response) { r.Wrapped[0] = 1 },
			func(r *response) { r.Storage.Copies = [2]uint32{empty, empty} },
			func(r *response) { r.Storage.Programmed = 1 },
		} {
			reply = good
			mutate(&reply)
			if err := signDigest(args, bytes.NewReader(digest[:]), &out, exchange); err == nil || out.Len() != 0 {
				t.Fatal("bad response must fail without emitting a signature")
			}
		}
	}
	for _, tc := range []struct {
		generation string
		size       int
	}{
		{"0", 32}, {"3", 32}, {"1", 31}, {"2", 33}, {"1", 64},
	} {
		args := []string{"--pins", path, "--generation", tc.generation}
		var out bytes.Buffer
		err := signDigest(args, bytes.NewReader(make([]byte, tc.size)), &out, func(request) (response, error) {
			t.Fatal("invalid signing request reached the probe")
			return response{}, nil
		})
		if err == nil || out.Len() != 0 {
			t.Fatal("invalid input should fail without output")
		}
	}
}

func TestFlashProofWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proof.wrapped")
	public := filepath.Join(dir, "proof.pins")
	sign := testSigner(t)
	if err := run([]string{"create", "--state", backup}, sign); err != nil {
		t.Fatal(err)
	}
	state, err := load(backup)
	if err != nil {
		t.Fatal(err)
	}
	for _, written := range []uint32{3, 0} {
		err = run([]string{"store", "--state", backup, "--pins", public}, func(req request) (response, error) {
			if req.Command != store || req.Wrapped != state.Wrapped || req.Expected != state.Keys {
				t.Fatal("store must confirm the existing identity before programming")
			}
			got, err := loadPublic(public)
			if err != nil || got != (pins{Keys: state.Keys}) {
				t.Fatalf("pins not saved before the first write: %v", err)
			}
			reply, err := sign(req)
			reply.Storage = storageReport{[2]uint32{record, record}, written}
			return reply, err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(public)
	if err != nil || len(data) != 168 || bytes.Contains(data, state.Wrapped[:]) {
		t.Fatal("expected only two public keys, version and checksum")
	}
	if err := os.Remove(backup); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		copies [2]uint32
		cause  uint32
		err    string
	}{
		{"both", [2]uint32{record, record}, 6, ""},
		{"only first", [2]uint32{record, occupied}, 6, ""},
		{"only second", [2]uint32{unreadable, record}, 6, ""},
		{"warm", [2]uint32{record, record}, 0x4010, "no power-on"},
		{"neither", [2]uint32{empty, empty}, 6, "no usable"},
		{"conflict", [2]uint32{conflict, conflict}, 6, "conflicting"},
		{"bad status", [2]uint32{record, 0}, 6, "invalid flash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := run([]string{"verify-flash", "--cold", "--pins", public}, func(req request) (response, error) {
				if req.Command != verifyFlash || req.Wrapped != (blob{}) || req.Expected != ([2]publicKey{}) ||
					req.Digests[0] == req.Digests[1] {
					t.Fatal("expected only challenges on the wire")
				}
				reply, err := sign(req)
				reply.ResetCause, reply.Wrapped, reply.Storage.Copies = tc.cause, blob{}, tc.copies
				return reply, err
			})
			if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("got %v, want %q", err, tc.err)
			}
		})
	}
	after, err := os.ReadFile(public)
	if err != nil || !bytes.Equal(data, after) {
		t.Fatal("flash verification changed the pinned keys")
	}
}

func TestFlashRejectsBadInputsBeforeProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proof.wrapped")
	public := filepath.Join(dir, "proof.pins")
	if err := run([]string{"create", "--state", path}, testSigner(t)); err != nil {
		t.Fatal(err)
	}
	refuse := func(args ...string) {
		t.Helper()
		err := run(args, func(request) (response, error) {
			t.Fatal("touched the board")
			return response{}, nil
		})
		if err == nil {
			t.Fatalf("accepted bad arguments or state: %v", args)
		}
	}
	refuse("verify-flash", "--pins", public)
	refuse("create", "--state", "")
	refuse("verify-flash", "--pins", "")
	refuse("store", "--state", path, "--pins", "")
	refuse("verify-flash", "--state", path)
	refuse("flash-status", "--state", path)
	refuse("store", "--state", path, "--pins", path)
	refuse("store", "--state", path, "--pins", public, "--cold")
	state, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	state.Keys[0], state.Keys[1] = state.Keys[1], state.Keys[0]
	if err := ensurePublic(public, state); err != nil {
		t.Fatal(err)
	}
	refuse("store", "--state", path, "--pins", public)
	refuse("export-pins", "--state", path, "--pins", public)
	if got, err := loadPublic(public); err != nil || got.Keys != state.Keys {
		t.Fatal("replaced mismatched pins")
	}
	bad, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	bad[9] ^= 1
	if err := os.WriteFile(public, bad, 0600); err != nil {
		t.Fatal(err)
	}
	refuse("verify-flash", "--pins", public)
	refuse("store", "--state", path, "--pins", public)
}

func TestOfflinePinRecovery(t *testing.T) {
	dir := t.TempDir()
	backup, public := filepath.Join(dir, "test.wrapped"), filepath.Join(dir, "test.pins")
	if err := run([]string{"create", "--state", backup}, testSigner(t)); err != nil {
		t.Fatal(err)
	}
	before, err := load(backup)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err := run([]string{"export-pins", "--state", backup, "--pins", public}, func(request) (response, error) {
			t.Fatal("offline export opened the probe")
			return response{}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if p, err := loadPublic(public); err != nil || p != (pins{Keys: before.Keys}) {
			t.Fatal("exported file must contain exactly the prior public keys")
		}
	}
	if after, err := load(backup); err != nil || before != after {
		t.Fatal("offline export changed the backup")
	}
}

func TestUnexpectedFlashReplies(t *testing.T) {
	req := request{Command: verifyFlash}
	reply, _ := testSigner(t)(req)
	reply.Wrapped = blob{}
	reply.Storage.Copies = [2]uint32{record, record}
	prior := pins{Keys: [2]publicKey{reply.Results[0].Key, reply.Results[1].Key}}
	for name, change := range map[string]func(*response){
		"blob returned":    func(r *response) { r.Wrapped[0] = 1 },
		"unexpected write": func(r *response) { r.Storage.Programmed = 1 },
		"wrong pins":       func(r *response) { r.Results[0], r.Results[1] = r.Results[1], r.Results[0] },
	} {
		t.Run(name, func(t *testing.T) {
			bad := reply
			change(&bad)
			if _, err := verify(req, bad, &prior); err == nil {
				t.Fatal("accepted invalid reply")
			}
		})
	}
	for _, report := range []storageReport{
		{[2]uint32{record, empty}, 1},
		{[2]uint32{record, record}, 4},
	} {
		if err := report.check(store); err == nil {
			t.Fatal("accepted bad write report")
		}
	}
	err := run([]string{"flash-status"}, func(req request) (response, error) {
		if req != (request{Command: flashStatus}) {
			t.Fatal("status request must have an empty payload")
		}
		return response{Storage: storageReport{Copies: [2]uint32{empty, empty}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProofAcrossBoots(t *testing.T) {
	if binary.Size(request{}) != 244 || binary.Size(response{}) != 320 {
		t.Fatal("wire format disagrees with probe.py")
	}
	path := filepath.Join(t.TempDir(), "proof.wrapped")
	sign := testSigner(t)
	var first request
	err := run([]string{"create", "--state", path}, func(req request) (response, error) {
		if req.Command != create || req.Wrapped != (blob{}) || req.Digests[0] == req.Digests[1] {
			t.Fatal("unexpected create request")
		}
		first = req
		return sign(req)
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cause     uint32
		cold      bool
		wantError bool
	}{
		{0x4010, false, false},
		{0x4010, true, true}, // Observed software reset.
		{0x0004, true, true}, // Voltage detect alone is insufficient.
		{0x0002, true, false},
		{0x0006, true, false}, // Observed cold boot with two flags set.
	} {
		args := []string{"verify", "--state", path}
		if tc.cold {
			args = append(args, "--cold")
		}
		err := run(args, func(req request) (response, error) {
			if req.Command != restore || req.Wrapped != state.Wrapped {
				t.Fatal("restore did not send the stored blob")
			}
			for i, digest := range req.Digests {
				if digest == first.Digests[i] {
					t.Fatal("reused challenge")
				}
			}
			reply, err := sign(req)
			reply.ResetCause = tc.cause
			return reply, err
		})
		if (err != nil) != tc.wantError || (err != nil && !strings.Contains(err.Error(), "no power-on")) {
			t.Fatalf("reset cause %#x, cold=%v: %v", tc.cause, tc.cold, err)
		}
	}
	after, err := load(path)
	if err != nil || after != state {
		t.Fatal("verification replaced the pinned state")
	}
}

func TestRejectBadProof(t *testing.T) {
	req := request{Command: create}
	for i := range req.Digests {
		rand.Read(req.Digests[i][:])
	}
	ok, _ := testSigner(t)(req)
	prior, err := verify(req, ok, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := testSigner(t)(req)
	other.Wrapped = prior.Wrapped
	if _, err := verify(req, other, &prior); err == nil {
		t.Fatal("accepted valid signatures from unpinned keys")
	}
	for name, mutate := range map[string]func(*response){
		"zero point":        func(r *response) { r.Results[0].Key = publicKey{} },
		"duplicate key":     func(r *response) { r.Results[1].Key = r.Results[0].Key },
		"damaged signature": func(r *response) { r.Results[1].Signature[33] ^= 1 },
		"zero signature":    func(r *response) { r.Results[0].Signature = [64]byte{} },
		"empty wrapped key": func(r *response) { r.Wrapped = blob{} },
		"swapped outputs":   func(r *response) { r.Results[0], r.Results[1] = r.Results[1], r.Results[0] },
	} {
		t.Run(name, func(t *testing.T) {
			reply := ok
			mutate(&reply)
			if _, err := verify(req, reply, nil); err == nil {
				t.Fatal("accepted invalid initial proof")
			}
		})
	}
	changed := ok
	changed.Wrapped[0] ^= 1
	if _, err := verify(req, changed, &prior); err == nil {
		t.Fatal("accepted changed wrapped master")
	}
	req.Digests[1][0] ^= 1
	if _, err := verify(req, ok, &prior); err == nil {
		t.Fatal("accepted response replayed against a different challenge")
	}
}

func TestStateFailuresBeforeProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.wrapped")
	failBeforeProbe := func(command string) {
		t.Helper()
		err := run([]string{command, "--state", path}, func(request) (response, error) {
			t.Fatal("touched the board")
			return response{}, nil
		})
		if err == nil {
			t.Fatal("accepted bad state")
		}
	}
	failBeforeProbe("verify")
	if err := run([]string{"create", "--state", path}, testSigner(t)); err != nil {
		t.Fatal(err)
	}
	failBeforeProbe("create")
	if err := save(path, pins{}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("state overwrite: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	failBeforeProbe("verify")
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	data[len(fileMagic)] ^= 1
	for _, bad := range [][]byte{data, data[:20], append(data, 0)} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		failBeforeProbe("verify")
	}
}
