// SPDX-License-Identifier: MIT

package crypto

import (
	"bytes"
	"reflect"
	"testing"
)

func TestHybridKeyExchange(t *testing.T) {
	encoded, seed, err := GenerateTransferSeed(false)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeTransferSeed(encoded)
	if err != nil || !UsesHybrid(decoded) || !bytes.Equal(decoded, seed) {
		t.Fatal("hybrid seed failed to round trip")
	}
	if _, err := DecodeSeed(encoded); err == nil {
		t.Fatal("legacy decoder accepted a hybrid seed")
	}
	sender, err := GenerateTransferKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := GenerateTransferReceiver(seed)
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "session"
	sendKeys, ciphertext, err := DeriveSenderKeys(sender, receiver.Public, receiver.KEMPublic, seed, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	receiveKeys, err := receiver.DeriveKeys(sender.Public, ciphertext, seed, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sendKeys, receiveKeys) {
		t.Fatal("hybrid peers derived different keys")
	}
	classical, err := ComputeSharedSecret(sender.Private, receiver.Public)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sendKeys.ParallelRoot, classical) || bytes.Equal(sendKeys.ParallelRoot, sendKeys.Confirm) {
		t.Fatal("parallel TCP root was not independently derived from the hybrid secret")
	}
	proof := ComputeConfirmation(sendKeys.Confirm, "sender", sender.Public, receiver.Public)
	ciphertext[0] ^= 1
	tamperedKeys, err := receiver.DeriveKeys(sender.Public, ciphertext, seed, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyConfirmation(tamperedKeys.Confirm, "sender", sender.Public, receiver.Public, proof) {
		t.Fatal("key confirmation accepted a modified hybrid ciphertext")
	}
}

func TestHybridTransferSeedRejectsMalformedEncoding(t *testing.T) {
	for _, invalid := range []string{"pqc1.", "pqc1.01", "pqc1._", "pqc1.zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "pqc2.1"} {
		if _, err := DecodeTransferSeed(invalid); err == nil {
			t.Errorf("accepted malformed seed %q", invalid)
		}
	}
}
