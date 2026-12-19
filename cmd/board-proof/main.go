// SPDX-License-Identifier: Apache-2.0

// Command board-proof verifies a disposable hardware signing identity.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	exportPins  = 0 // Host only. Never sent to the board.
	create      = 1
	restore     = 2
	flashStatus = 3
	verifyFlash = 4
	store       = 0x57524954
	signFirst   = 0x53494731
	signSecond  = 0x53494732
	powerOn     = 1 << 1 // MCXN947 CMC_SRS_POR
	fileMagic   = "M4ELS001"
	publicMagic = "M4PUB001"
)

const (
	empty = iota + 1
	record
	occupied
	unreadable
	conflict
)

type publicKey [64]byte // X || Y, big endian
type blob [48]byte      // RFC 3394 container including ELS properties

type pins struct {
	Wrapped blob
	Keys    [2]publicKey
}

type request struct {
	Command  uint32
	Wrapped  blob
	Digests  [2][32]byte
	Expected [2]publicKey
}

type storageReport struct {
	Copies     [2]uint32
	Programmed uint32
}

type proof struct {
	Key       publicKey
	Signature [64]byte // r || s, big endian
}

type response struct {
	ResetCause uint32
	Wrapped    blob
	Results    [2]proof
	Storage    storageReport
}

func main() {
	if err := run(os.Args[1:], probe); err != nil {
		fmt.Fprintln(os.Stderr, "board-proof:", err)
		os.Exit(1)
	}
}

type options struct {
	command          uint32
	path, publicPath string
	cold             bool
}

func parseOptions(args []string) (options, error) {
	const usage = "usage: board-proof create|verify|flash-status|store|verify-flash|export-pins|sign-digest [options]"
	if len(args) == 0 {
		return options{}, errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	var opts options
	switch args[0] {
	case "create":
		opts.command = create
	case "verify":
		opts.command = restore
	case "store":
		opts.command = store
	case "flash-status":
		opts.command = flashStatus
	case "verify-flash":
		opts.command = verifyFlash
	case "export-pins":
		opts.command = exportPins
	default:
		return options{}, errors.New(usage)
	}
	needState := opts.command != flashStatus && opts.command != verifyFlash
	needPins := opts.command == store || opts.command == verifyFlash || opts.command == exportPins
	if needState {
		flags.StringVar(&opts.path, "state", ".data/board/proof.wrapped", "private wrapped state file")
	}
	if needPins {
		flags.StringVar(&opts.publicPath, "pins", ".data/board/proof.pins", "public verification keys")
	}
	if opts.command == restore || opts.command == verifyFlash {
		flags.BoolVar(&opts.cold, "cold", false, "require a power-on reset before verification")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 || (needState && filepath.Ext(opts.path) != ".wrapped") ||
		(needPins && filepath.Ext(opts.publicPath) != ".pins") {
		return options{}, errors.New("expected --state FILE.wrapped or --pins FILE.pins with no extra arguments")
	}
	return opts, nil
}

func run(args []string, exchange func(request) (response, error)) error {
	if len(args) > 0 && args[0] == "sign-digest" {
		return signDigest(args[1:], os.Stdin, os.Stdout, exchange)
	}
	opts, err := parseOptions(args)
	if err != nil {
		return err
	}
	req := request{Command: opts.command}
	var prior *pins
	switch req.Command {
	case flashStatus:
		reply, err := exchange(req)
		if err != nil {
			return err
		}
		if reply != (response{ResetCause: reply.ResetCause, Storage: reply.Storage}) {
			return errors.New("unexpected proof data in flash status")
		}
		return reply.Storage.check(req.Command)
	case verifyFlash:
		saved, err := loadPublic(opts.publicPath)
		if err != nil {
			return err
		}
		prior = &saved
	case restore, store, exportPins:
		saved, err := load(opts.path)
		if err != nil {
			return err
		}
		prior = &saved
		req.Wrapped = saved.Wrapped
		if req.Command != restore {
			if err := ensurePublic(opts.publicPath, saved); err != nil {
				return err
			}
			if req.Command == exportPins {
				fmt.Printf("Verified public pins in %s against the backup. No board access.\n", opts.publicPath)
				return nil
			}
			req.Expected = saved.Keys
		}
	case create:
		if _, err := os.Lstat(opts.path); err == nil {
			return errors.New("state already exists, use verify or a new --state path")
		} else if !os.IsNotExist(err) {
			return err
		}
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
	if opts.cold && reply.ResetCause&powerOn == 0 {
		return fmt.Errorf("valid signatures, but no power-on reset observed (CMC_SRS=%#x)", reply.ResetCause)
	}
	if prior == nil {
		if err := save(opts.path, current); err != nil {
			return err
		}
		fmt.Println("Saved wrapped state and pinned both public keys.")
	} else {
		fmt.Printf("Both pinned keys recovered. Pre-probe CMC_SRS=%#x, power-on=%t\n",
			reply.ResetCause, reply.ResetCause&powerOn != 0)
	}
	if req.Command == store {
		fmt.Printf("Flash copies checked. Pages programmed this run: %d. Public pins: %s\n",
			bits.OnesCount32(reply.Storage.Programmed), opts.publicPath)
	}
	for i, key := range current.Keys {
		hash := sha256.Sum256(key[:])
		fmt.Printf("generation %d  SHA-256(X || Y) %x  verified\n", i+1, hash)
	}
	fmt.Println("PASS  Fresh signatures verified. Changed digests and swapped keys rejected.")
	return nil
}

// signDigest reads an already hashed message. Reserve stdout for one DER
// signature so a caller can pass it directly to an X.509 or TLS verifier.
func signDigest(args []string, input io.Reader, output io.Writer, exchange func(request) (response, error)) error {
	flags := flag.NewFlagSet("sign-digest", flag.ContinueOnError)
	generation := flags.Int("generation", 0, "required signing key generation (1 or 2)")
	path := flags.String("pins", ".data/board/proof.pins", "public verification keys")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*generation != 1 && *generation != 2) || filepath.Ext(*path) != ".pins" {
		return errors.New("usage: sign-digest --generation 1|2 [--pins FILE.pins] < SHA256.bin > signature.der")
	}
	saved, err := loadPublic(*path)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(input, sha256.Size+1))
	if err != nil {
		return err
	}
	if len(data) != sha256.Size {
		return errors.New("expected exactly 32 raw SHA-256 digest bytes on stdin")
	}
	i := *generation - 1
	req := request{Command: [2]uint32{signFirst, signSecond}[i]}
	req.Expected[i] = saved.Keys[i]
	copy(req.Digests[i][:], data)
	reply, err := exchange(req)
	if err != nil {
		return err
	}
	if err := reply.Storage.check(req.Command); err != nil {
		return err
	}
	if reply.Wrapped != (blob{}) || reply.Results[1-i] != (proof{}) {
		return errors.New("unexpected data in single-signature response")
	}
	result := reply.Results[i]
	if result.Key != saved.Keys[i] {
		return errors.New("returned key does not match the requested generation")
	}
	keys, err := saved.publicKeys()
	if err != nil {
		return err
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(result.Signature[:32]),
		new(big.Int).SetBytes(result.Signature[32:]),
	})
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(keys[i], data, der) {
		return errors.New("signature does not verify against the supplied digest")
	}
	_, err = output.Write(der)
	return err
}

func (s storageReport) check(command uint32) error {
	if command == create || command == restore {
		if s != (storageReport{}) {
			return errors.New("unexpected flash activity")
		}
		return nil
	}
	if s.Programmed > 3 || (command != store && s.Programmed != 0) {
		return errors.New("unexpected flash write report")
	}
	names := [...]string{empty: "blank", record: "record", occupied: "occupied", unreadable: "unreadable", conflict: "conflict"}
	var valid int
	for _, state := range s.Copies {
		if state < empty || state > conflict {
			return errors.New("invalid flash copy status")
		}
		if state == record {
			valid++
		}
	}
	if command != signFirst && command != signSecond {
		fmt.Printf("Flash 0x001e0000=%s  0x001e2000=%s\n", names[s.Copies[0]], names[s.Copies[1]])
	}
	if s.Copies[0] == conflict || s.Copies[1] == conflict {
		return errors.New("conflicting records in flash")
	}
	if command == store && valid != 2 {
		return errors.New("both flash records must verify after store")
	}
	if (command == verifyFlash || command == signFirst || command == signSecond) && valid == 0 {
		return errors.New("no usable flash record")
	}
	if valid == 1 {
		fmt.Fprintln(os.Stderr, "WARNING: only one usable flash copy")
	}
	return nil
}

func probe(req request) (response, error) {
	var reply response
	var input bytes.Buffer
	if err := binary.Write(&input, binary.LittleEndian, req); err != nil {
		return reply, err
	}
	cmd := exec.Command("python3", "-B", "firmware/key-proof/probe.py", ".cache/board-proof/key_proof_cm33_core0.elf")
	if req.Command == store {
		cmd.Args = append(cmd.Args, "--allow-store")
	}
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
	if err := reply.Storage.check(req.Command); err != nil {
		return pins{}, err
	}
	next := pins{Wrapped: reply.Wrapped}
	if req.Command == verifyFlash {
		if prior == nil || req.Wrapped != (blob{}) || next.Wrapped != (blob{}) {
			return pins{}, errors.New("flash verification requires public pins only")
		}
	} else if next.Wrapped == (blob{}) {
		return pins{}, errors.New("empty wrapped master")
	}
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
	return saveRecord(path, fileMagic, state)
}

// Persist just the public points before STORE can change the board. A retry
// must use exactly the existing pins, even if the last write was interrupted.
func ensurePublic(path string, state pins) error {
	if err := saveRecord(path, publicMagic, state.Keys); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	prior, err := loadPublic(path)
	if err != nil {
		return err
	}
	if prior.Keys != state.Keys {
		return errors.New("public pins do not match the wrapped state")
	}
	return nil
}

func saveRecord(path, magic string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := binary.Append([]byte(magic), binary.LittleEndian, value)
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
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func load(path string) (pins, error) {
	var state pins
	if err := loadRecord(path, fileMagic, &state); err != nil {
		return state, err
	}
	if state.Wrapped == (blob{}) {
		return state, errors.New("empty wrapped master")
	}
	_, err := state.publicKeys()
	return state, err
}

func loadPublic(path string) (pins, error) {
	var state pins
	if err := loadRecord(path, publicMagic, &state.Keys); err != nil {
		return state, err
	}
	_, err := state.publicKeys()
	return state, err
}

func loadRecord(path, magic string, value any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("expected a private regular state file (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	n := len(magic) + binary.Size(value)
	data, err := io.ReadAll(io.LimitReader(f, int64(n+sha256.Size+1)))
	if err != nil {
		return err
	}
	if len(data) != n+sha256.Size || !bytes.HasPrefix(data, []byte(magic)) {
		return errors.New("invalid state format")
	}
	// Detect accidental corruption before passing a blob to ELS. A trusted
	// host and state file are required. This checksum cannot authenticate them.
	sum := sha256.Sum256(data[:n])
	if !bytes.Equal(data[n:], sum[:]) {
		return errors.New("state checksum mismatch")
	}
	_, err = binary.Decode(data[len(magic):n], binary.LittleEndian, value)
	return err
}
