// SPDX-License-Identifier: MIT

package crypto

import (
	"crypto/mlkem"
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/hkdf"
)

const hybridRequired = "this transfer requires X25519 + ML-KEM-768; update both peers"

type TransferReceiver struct {
	*KeyPair
	KEMPublic []byte
	kem       *mlkem.DecapsulationKey768
}

func GenerateTransferReceiver(seed []byte) (*TransferReceiver, error) {
	kp, err := GenerateTransferKeyPair()
	if err != nil {
		return nil, err
	}
	r := &TransferReceiver{KeyPair: kp}
	if UsesHybrid(seed) {
		r.kem, err = mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("generating ML-KEM-768 key: %w", err)
		}
		r.KEMPublic = r.kem.EncapsulationKey().Bytes()
	}
	return r, nil
}

// DeriveSenderKeys returns the ML-KEM ciphertext to send alongside the
// sender's X25519 public key for a hybrid link.
func DeriveSenderKeys(kp *KeyPair, receiverPub, kemPublic, seed []byte, sessionID string) (*DerivedKeys, []byte, error) {
	if !UsesHybrid(seed) {
		if len(kemPublic) != 0 {
			return nil, nil, fmt.Errorf("unexpected ML-KEM key for a legacy transfer link")
		}
		keys, err := DeriveKeys(kp.Private, receiverPub, seed, sessionID, kp.Public, receiverPub)
		return keys, nil, err
	}
	if len(kemPublic) != mlkem.EncapsulationKeySize768 {
		return nil, nil, fmt.Errorf("%s (missing or invalid encapsulation key)", hybridRequired)
	}
	encapsulationKey, err := mlkem.NewEncapsulationKey768(kemPublic)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid ML-KEM-768 encapsulation key: %w", err)
	}
	secret, ciphertext := encapsulationKey.Encapsulate()
	defer clear(secret)
	keys, err := deriveHybridKeys(kp.Private, receiverPub, seed, sessionID, kp.Public, receiverPub, kemPublic, ciphertext, secret)
	return keys, ciphertext, err
}

func (r *TransferReceiver) DeriveKeys(senderPub, kemCiphertext, seed []byte, sessionID string) (*DerivedKeys, error) {
	if !UsesHybrid(seed) {
		if len(kemCiphertext) != 0 {
			return nil, fmt.Errorf("unexpected ML-KEM ciphertext for a legacy transfer link")
		}
		return DeriveKeys(r.Private, senderPub, seed, sessionID, senderPub, r.Public)
	}
	if r.kem == nil || len(kemCiphertext) != mlkem.CiphertextSize768 {
		return nil, fmt.Errorf("%s (missing or invalid ciphertext)", hybridRequired)
	}
	secret, err := r.kem.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulating ML-KEM-768 ciphertext: %w", err)
	}
	defer clear(secret)
	return deriveHybridKeys(r.Private, senderPub, seed, sessionID, senderPub, r.Public, r.KEMPublic, kemCiphertext, secret)
}

func deriveHybridKeys(private, peerPub, seed []byte, sessionID string, senderPub, receiverPub, kemPublic, kemCiphertext, kemSecret []byte) (*DerivedKeys, error) {
	protocol, err := TransferProtocol(senderPub, receiverPub)
	if err != nil {
		return nil, err
	}
	if protocol != 3 {
		return nil, fmt.Errorf("%s (peer did not advertise transfer v3)", hybridRequired)
	}
	classical, err := ComputeSharedSecret(private, peerPub)
	if err != nil {
		return nil, err
	}
	defer clear(classical)

	// All public fields after sessionID have fixed lengths. Keep the v3 bits
	// in the transcript, and bind the KEM key and ciphertext to both roles.
	hash := sha256.New()
	hash.Write([]byte(sessionID))
	hash.Write(senderPub)
	hash.Write(receiverPub)
	hash.Write(kemPublic)
	hash.Write(kemCiphertext)
	info := hash.Sum([]byte("sp2p-pqc1"))
	shared := make([]byte, 0, KeySize+mlkem.SharedKeySize)
	shared = append(shared, classical...)
	shared = append(shared, kemSecret...)
	defer clear(shared)

	prk := hkdf.Extract(sha256.New, shared, seed)
	defer clear(prk)
	keys, err := deriveSessionKeys(prk, info)
	if err != nil {
		return nil, err
	}
	keys.ParallelRoot, err = hkdfExpand(prk, info, "parallel-tcp-root", KeySize)
	if err != nil {
		return nil, err
	}
	return keys, nil
}
