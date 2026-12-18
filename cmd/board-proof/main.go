// SPDX-License-Identifier: Apache-2.0

// Command board-proof verifies a disposable hardware signing identity.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	create    = 1
	restore   = 2
	powerOn   = 1 << 1 // MCXN947 CMC_SRS_POR
	fileMagic = "M4ELS001"
)

type publicKey [64]byte // X || Y, big endian
type blob [48]byte      // RFC 3394 container including ELS properties

type pins struct {
	Wrapped blob
	Keys    [2]publicKey
}

type request struct {
	Command uint32
	Wrapped blob
	Digests [2][32]byte
}

type response struct {
	ResetCause uint32
	Wrapped    blob
	Results    [2]struct {
		Key       publicKey
		Signature [64]byte // r || s, big endian
	}
}

func main() {
	if err := run(os.Args[1:], probe); err != nil {
		fmt.Fprintln(os.Stderr, "board-proof:", err)
		os.Exit(1)
	}
}

func run(args []string, exchange func(request) (response, error)) error {
	if len(args) == 0 || (args[0] != "create" && args[0] != "verify") {
		return errors.New("usage: board-proof create|verify [--state FILE.wrapped] [--cold]")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("state", ".data/board/proof.wrapped", "private wrapped state file")
	cold := flags.Bool("cold", false, "require a power-on reset before verification")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || filepath.Ext(*path) != ".wrapped" || (*cold && args[0] != "verify") {
		return errors.New("use a .wrapped state file and specify --cold only with verify")
	}

	var prior *pins
	req := request{Command: create}
	if args[0] == "verify" {
		saved, err := load(*path)
		if err != nil {
			return err
		}
		prior = &saved
		req.Command, req.Wrapped = restore, saved.Wrapped
	} else if _, err := os.Lstat(*path); err == nil {
		return errors.New("state already exists, use verify or a new --state path")
	} else if !os.IsNotExist(err) {
		return err
	}
	for i := range req.Digests {
		var challenge [32]byte
		rand.Read(challenge[:])
		req.Digests[i] = sha256.Sum256(append([]byte("spiffe-secenclave-lab/proof/v1\x00"), challenge[:]...))
	}
	reply, err := exchange(req)
	if err != nil {
		return err
	}
	current, err := verify(req, reply, prior)
	if err != nil {
		return err
	}
	if *cold && reply.ResetCause&powerOn == 0 {
		return fmt.Errorf("valid signatures, but no power-on reset observed (CMC_SRS=%#x)", reply.ResetCause)
	}
	if prior == nil {
		if err := save(*path, current); err != nil {
			return err
		}
		fmt.Println("Saved wrapped state and pinned both public keys.")
	} else {
		fmt.Printf("Both pinned keys recovered. Pre-probe CMC_SRS=%#x, power-on=%t\n",
			reply.ResetCause, reply.ResetCause&powerOn != 0)
	}
	for i, key := range current.Keys {
		hash := sha256.Sum256(key[:])
		fmt.Printf("generation %d  SHA-256(X || Y) %x  verified\n", i+1, hash)
	}
	fmt.Println("PASS  Fresh signatures verified. Changed digests and swapped keys rejected.")
	return nil
}

func probe(req request) (response, error) {
	var reply response
	var input bytes.Buffer
	if err := binary.Write(&input, binary.LittleEndian, req); err != nil {
		return reply, err
	}
	cmd := exec.Command("python3", "-B", "firmware/key-proof/probe.py", ".cache/board-proof/key_proof_cm33_core0.elf")
	cmd.Stdin, cmd.Stderr = &input, os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return reply, fmt.Errorf("probe failed: %w", err)
	}
	if len(raw) != binary.Size(reply) {
		return reply, fmt.Errorf("invalid probe reply length %d", len(raw))
	}
	_, err = binary.Decode(raw, binary.LittleEndian, &reply)
	return reply, err
}

func (p pins) publicKeys() ([2]*ecdsa.PublicKey, error) {
	var keys [2]*ecdsa.PublicKey
	if p.Wrapped == (blob{}) {
		return keys, errors.New("empty wrapped master")
	}
	if p.Keys[0] == p.Keys[1] {
		return keys, errors.New("both generations returned the same key")
	}
	for i, key := range p.Keys {
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, key[:]...))
		if err != nil {
			return keys, fmt.Errorf("invalid generation %d P-256 public key: %w", i+1, err)
		}
		keys[i] = pub
	}
	return keys, nil
}

func verify(req request, reply response, prior *pins) (pins, error) {
	next := pins{Wrapped: reply.Wrapped}
	if prior != nil && next.Wrapped != prior.Wrapped {
		return pins{}, errors.New("changed wrapped master")
	}
	for i, result := range reply.Results {
		next.Keys[i] = result.Key
		if prior != nil && result.Key != prior.Keys[i] {
			return pins{}, fmt.Errorf("generation %d does not match its pinned public key", i+1)
		}
	}
	keys, err := next.publicKeys()
	if err != nil {
		return pins{}, err
	}
	for i, result := range reply.Results {
		r := new(big.Int).SetBytes(result.Signature[:32])
		s := new(big.Int).SetBytes(result.Signature[32:])
		digest := req.Digests[i]
		changed := digest
		changed[0] ^= 1
		if !ecdsa.Verify(keys[i], digest[:], r, s) ||
			ecdsa.Verify(keys[i], changed[:], r, s) ||
			ecdsa.Verify(keys[1-i], digest[:], r, s) {
			return pins{}, fmt.Errorf("generation %d signature checks failed", i+1)
		}
	}
	return next, nil
}

func save(path string, state pins) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := binary.Append([]byte(fileMagic), binary.LittleEndian, state)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, sum[:]...)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func load(path string) (pins, error) {
	var state pins
	info, err := os.Lstat(path)
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return state, errors.New("expected a private regular state file (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return state, err
	}
	defer f.Close()
	n := len(fileMagic) + binary.Size(state)
	data, err := io.ReadAll(io.LimitReader(f, int64(n+sha256.Size+1)))
	if err != nil {
		return state, err
	}
	if len(data) != n+sha256.Size || !bytes.HasPrefix(data, []byte(fileMagic)) {
		return state, errors.New("invalid state format")
	}
	// Detect accidental corruption before passing a blob to ELS. A trusted
	// host and state file are required. This checksum cannot authenticate them.
	sum := sha256.Sum256(data[:n])
	if !bytes.Equal(data[n:], sum[:]) {
		return state, errors.New("state checksum mismatch")
	}
	if _, err = binary.Decode(data[len(fileMagic):n], binary.LittleEndian, &state); err != nil {
		return state, err
	}
	_, err = state.publicKeys()
	return state, err
}
