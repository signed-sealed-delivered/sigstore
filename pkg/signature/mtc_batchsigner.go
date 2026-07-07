// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package signature

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
)

// BuildLeaf is called at seal time with the log number and the assigned Merkle
// leaf index. It returns the leaf bytes for that index, which are hashed into
// the Merkle tree and returned to the caller. For certificates the leaf is the
// TBSCertificate whose serialNumber encodes (logNumber<<48)|leafIndex, and the
// caller uses the returned bytes to assemble the final certificate. The callback
// builds the leaf directly.
type BuildLeaf func(logNumber uint16, leafIndex uint64) ([]byte, error)

// BuildFinalLeaf is called by the MTCSigner after the precert Merkle tree has
// been cosigned. ctx is the signer's background context. It receives the
// precert TBS and the encoded MTCProof over the precert tree, and returns the
// final TBS for the second Merkle tree. The callback handles CT log submission.
// Configure it via MTCSignerConfig.BuildFinalLeaf; nil means no CT.
type BuildFinalLeaf func(ctx context.Context, precertTBS []byte, precertProofBytes []byte) ([]byte, error)

// CosignerConfig identifies a single cosigner within an MTCSigner.
// The cosigner's identity string is derived from the public key.
type CosignerConfig struct {
	// Key signs the batch subtree root.
	Key Signer
}

// MTCSignerConfig holds configuration for NewMTCSigner.
type MTCSignerConfig struct {
	// LogID identifies the log (URL or OID string). Stored in MTCTrustAnchor.
	LogID string

	// LogOrigin is the origin string used in cosignature messages.
	LogOrigin string

	// LogNumber is the issuance log number within the CA (1..65535 per the MTC
	// spec, section 5.2). Must be at least 1.
	LogNumber uint16

	// Cosigners are the keys that cosign each batch subtree root. At least one
	// is required. When multiple are configured, every proof contains an
	// MTCSignature from each, sharing the same Merkle path.
	Cosigners []CosignerConfig

	// BatchSize is the number of submissions that trigger an immediate flush.
	// A value of 0 means only the timer drives flushing.
	BatchSize int

	// FlushInterval is the maximum time a submission waits before the batch is sealed.
	FlushInterval time.Duration

	// InitialStart is the global log index for the first leaf of the first batch.
	InitialStart uint64

	// BuildFinalLeaf, when non-nil, enables CT-aware two-phase sealing. After
	// the precert Merkle tree is cosigned, this callback is called for each leaf
	// to submit the precert to a CT log and return the final TBS. See
	// BuildFinalLeaf for the full contract. Nil means single-phase (no CT).
	BuildFinalLeaf BuildFinalLeaf
}

type cosignerEntry struct {
	id  string
	key Signer
}

// MTCSigner collects pre-TBS bytes submitted concurrently by multiple
// requests, seals them into a Merkle batch, cosigns the subtree root with
// every configured cosigner, and returns an encoded MTCProof to each caller.
type MTCSigner struct {
	anchor         *mtccrypto.MTCTrustAnchor
	logNumber      uint16
	logOrigin      string
	cosigners      []cosignerEntry
	batchSize      int
	flushInterval  time.Duration
	buildFinalLeaf BuildFinalLeaf // nil when CT log submission is not configured
	nextStart      atomic.Uint64
	submissions    chan *mtcSubmission
	ctx            context.Context
	cancel         context.CancelFunc
}

type mtcSubmission struct {
	buildLeaf      BuildLeaf
	storeLeafIndex bool
	resultCh       chan<- mtcResult
}

type mtcResult struct {
	leaf       []byte
	proofBytes []byte
	err        error
}

// NewMTCSigner creates an MTCSigner. Call Start before signing.
func NewMTCSigner(cfg MTCSignerConfig) (*MTCSigner, error) {
	if len(cfg.Cosigners) == 0 {
		return nil, errors.New("at least one cosigner is required")
	}
	if cfg.LogNumber < 1 {
		return nil, errors.New("LogNumber must be at least 1")
	}
	if cfg.FlushInterval <= 0 {
		return nil, errors.New("FlushInterval must be positive")
	}

	cosignerKeys := make(map[string]crypto.PublicKey, len(cfg.Cosigners))
	cosigners := make([]cosignerEntry, len(cfg.Cosigners))
	for i, c := range cfg.Cosigners {
		if c.Key == nil {
			return nil, fmt.Errorf("cosigner %d: Key is required", i)
		}
		pub, err := c.Key.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("cosigner %d: getting public key: %w", i, err)
		}
		keyID, err := cryptoutils.NewKeyIdentity(pub)
		if err != nil {
			return nil, fmt.Errorf("cosigner %d: computing key identity: %w", i, err)
		}
		id := keyID.IDString()
		cosignerKeys[id] = pub
		cosigners[i] = cosignerEntry{id: id, key: c.Key}
	}

	// LogID defaults to LogOrigin when not set; LogOrigin is already unique
	// per log (derived from SHA-256(CA SPKI) + log number).
	logID := cfg.LogID
	if logID == "" {
		logID = cfg.LogOrigin
	}

	anchor := &mtccrypto.MTCTrustAnchor{
		LogID:         logID,
		LogOrigin:     cfg.LogOrigin,
		LogNumber:     cfg.LogNumber,
		HashAlgorithm: crypto.SHA256,
		CosignerKeys:  cosignerKeys,
	}

	s := &MTCSigner{
		anchor:         anchor,
		logNumber:      cfg.LogNumber,
		logOrigin:      cfg.LogOrigin,
		cosigners:      cosigners,
		batchSize:      cfg.BatchSize,
		flushInterval:  cfg.FlushInterval,
		buildFinalLeaf: cfg.BuildFinalLeaf,
		submissions:    make(chan *mtcSubmission, 4096),
	}
	s.nextStart.Store(cfg.InitialStart)
	return s, nil
}

// Start launches the background flush loop. Must be called before signing.
func (s *MTCSigner) Start(ctx context.Context) {
	s.ctx, s.cancel = context.WithCancel(ctx)
	go s.flushLoop()
}

// Stop cancels the flush loop.
func (s *MTCSigner) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
}

// PublicKey implements signature.Signer. Returns the MTCTrustAnchor so callers
// can pass it to LoadVerifier to obtain an MTCVerifier.
func (s *MTCSigner) PublicKey(_ ...PublicKeyOption) (crypto.PublicKey, error) {
	return s.anchor, nil
}

// SignMessage implements signature.Signer. The whole message is the Merkle leaf
// (index-independent) and the assigned leaf index is stored in the MTCProof.
// Used for non-certificate entries such as Rekor SETs and checkpoints.
func (s *MTCSigner) SignMessage(message io.Reader, _ ...SignOption) ([]byte, error) {
	msg, err := io.ReadAll(message)
	if err != nil {
		return nil, fmt.Errorf("reading message: %w", err)
	}
	buildLeaf := func(_ uint16, _ uint64) ([]byte, error) { return msg, nil }
	_, proof, err := s.submitAndWait(buildLeaf, true)
	return proof, err
}

// BatchSign submits buildLeaf for batch signing. At seal time buildLeaf is
// called with the assigned leaf index and must return the leaf bytes (e.g. a
// TBSCertificate whose serialNumber encodes the index). When the signer was
// configured with a BuildFinalLeaf, a two-phase CT path runs automatically.
// Returns the built leaf and the encoded proof.
func (s *MTCSigner) BatchSign(buildLeaf BuildLeaf) ([]byte, []byte, error) {
	return s.submitAndWait(buildLeaf, false)
}

// UsesPrecert reports whether this signer is configured to submit precerts to a CT log.
func (s *MTCSigner) UsesPrecert() bool {
	return s.buildFinalLeaf != nil
}

// Anchor returns the MTCTrustAnchor this MTCSigner produces proofs for.
func (s *MTCSigner) Anchor() *mtccrypto.MTCTrustAnchor {
	return s.anchor
}

func (s *MTCSigner) submitAndWait(buildLeaf BuildLeaf, storeLeafIndex bool) ([]byte, []byte, error) {
	if s.ctx == nil {
		return nil, nil, errors.New("MTCSigner.Start has not been called")
	}
	resultCh := make(chan mtcResult, 1)
	sub := &mtcSubmission{buildLeaf: buildLeaf, storeLeafIndex: storeLeafIndex, resultCh: resultCh}
	select {
	case s.submissions <- sub:
	case <-s.ctx.Done():
		return nil, nil, fmt.Errorf("MTC signer shutting down: %w", s.ctx.Err())
	}
	select {
	case res := <-resultCh:
		return res.leaf, res.proofBytes, res.err
	case <-s.ctx.Done():
		return nil, nil, fmt.Errorf("MTC signer shutting down: %w", s.ctx.Err())
	}
}

func (s *MTCSigner) flushLoop() {
	timer := time.NewTimer(s.flushInterval)
	defer timer.Stop()

	var pending []*mtcSubmission
	for {
		select {
		case sub := <-s.submissions:
			pending = append(pending, sub)
			if s.batchSize > 0 && len(pending) >= s.batchSize {
				s.seal(pending)
				pending = pending[:0]
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(s.flushInterval)
			}
		case <-timer.C:
			if len(pending) > 0 {
				s.seal(pending)
				pending = pending[:0]
			}
			timer.Reset(s.flushInterval)
		case <-s.ctx.Done():
			if len(pending) > 0 {
				s.seal(pending)
			}
			return
		}
	}
}

// cosignBatch signs the given subtree root with all configured cosigners and
// returns one MTCSignature per cosigner.
func (s *MTCSigner) cosignBatch(root []byte, start, end uint64) ([]mtccrypto.MTCSignature, error) {
	cosignatures := make([]mtccrypto.MTCSignature, 0, len(s.cosigners))
	for _, c := range s.cosigners {
		cosigMsg := mtccrypto.BuildCosignatureMessage(c.id, s.logOrigin, start, end, root)
		sig, err := c.key.SignMessage(bytes.NewReader(cosigMsg))
		if err != nil {
			return nil, fmt.Errorf("cosigning subtree root with %s: %w", c.id, err)
		}
		cosignatures = append(cosignatures, mtccrypto.MTCSignature{CosignerID: c.id, Signature: sig})
	}
	return cosignatures, nil
}

func (s *MTCSigner) seal(batch []*mtcSubmission) {
	n := uint64(len(batch))
	start := s.nextStart.Add(n) - n
	end := start + n - 1

	// Build each leaf at its assigned index and hash it into the Merkle tree.
	leaves := make([][]byte, n)
	leafHashes := make([][]byte, n)
	for i, sub := range batch {
		leafIndex := start + uint64(i)
		leaf, err := sub.buildLeaf(s.logNumber, leafIndex)
		if err != nil {
			s.broadcastError(batch, fmt.Errorf("building leaf %d: %w", leafIndex, err))
			return
		}
		leaves[i] = leaf
		leafHashes[i] = mtccrypto.HashLeaf(leaf)
	}

	root, paths, err := mtccrypto.BuildInclusionProofs(leafHashes)
	if err != nil {
		s.broadcastError(batch, fmt.Errorf("building inclusion proofs: %w", err))
		return
	}

	cosignatures, err := s.cosignBatch(root, start, end)
	if err != nil {
		s.broadcastError(batch, err)
		return
	}

	if s.buildFinalLeaf != nil {
		// CT path: call s.buildFinalLeaf for each leaf (CT submission + SCT
		// embedding), then build and cosign a second Merkle tree over the
		// final TBSes.
		finalLeaves := make([][]byte, n)
		finalHashes := make([][]byte, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range batch {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				precertProof := mtccrypto.MTCProof{
					Start:        start,
					End:          end,
					Path:         paths[i],
					Cosignatures: cosignatures,
				}
				finalLeaf, err := s.buildFinalLeaf(s.ctx, leaves[i], precertProof.Encode())
				if err != nil {
					errs[i] = fmt.Errorf("building final leaf %d: %w", start+uint64(i), err)
					return
				}
				finalLeaves[i] = finalLeaf
				finalHashes[i] = mtccrypto.HashLeaf(finalLeaf)
			}(i)
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			s.broadcastError(batch, err)
			return
		}

		finalRoot, finalPaths, err := mtccrypto.BuildInclusionProofs(finalHashes)
		if err != nil {
			s.broadcastError(batch, fmt.Errorf("building final inclusion proofs: %w", err))
			return
		}
		finalCosigs, err := s.cosignBatch(finalRoot, start, end)
		if err != nil {
			s.broadcastError(batch, err)
			return
		}

		leaves = finalLeaves
		paths = finalPaths
		cosignatures = finalCosigs
	}

	for i, sub := range batch {
		proof := mtccrypto.MTCProof{
			Start:        start,
			End:          end,
			Path:         paths[i],
			Cosignatures: cosignatures,
		}
		if sub.storeLeafIndex {
			idx := start + uint64(i)
			proof.LeafIndex = &idx
			// Encode logNumber in Extensions (big-endian uint16) so the
			// verifier can reconstruct the log origin without the serial.
			proof.Extensions = []byte{byte(s.logNumber >> 8), byte(s.logNumber)}
		}
		sub.resultCh <- mtcResult{leaf: leaves[i], proofBytes: proof.Encode()}
	}
}

func (s *MTCSigner) broadcastError(batch []*mtcSubmission, err error) {
	for _, sub := range batch {
		sub.resultCh <- mtcResult{err: err}
	}
}

var _ BatchSigner = (*MTCSigner)(nil)
