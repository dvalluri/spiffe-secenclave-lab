// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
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

func TestProofAcrossBoots(t *testing.T) {
	if binary.Size(request{}) != 116 || binary.Size(response{}) != 308 {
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
