package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	plaintext := []byte(`{"title":"GitHub","password":"secret"}`)

	payload, err := EncryptWithParams(plaintext, "correct horse battery staple", testKDFParams())
	if err != nil {
		t.Fatalf("EncryptWithParams returned error: %v", err)
	}

	decrypted, err := Decrypt(payload, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Decrypt returned error: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted payload = %q, want %q", decrypted, plaintext)
	}
	if bytes.Contains(payload.Ciphertext, []byte("secret")) {
		t.Fatal("ciphertext contains plaintext secret")
	}
}

func TestDecryptRejectsWrongPassword(t *testing.T) {
	payload, err := EncryptWithParams([]byte("secret"), "right-password", testKDFParams())
	if err != nil {
		t.Fatalf("EncryptWithParams returned error: %v", err)
	}

	_, err = Decrypt(payload, "wrong-password")
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Decrypt error = %v, want %v", err, ErrDecrypt)
	}
}

func TestEncryptUsesFreshSaltAndNonce(t *testing.T) {
	first, err := EncryptWithParams([]byte("same plaintext"), "password", testKDFParams())
	if err != nil {
		t.Fatalf("first EncryptWithParams returned error: %v", err)
	}
	second, err := EncryptWithParams([]byte("same plaintext"), "password", testKDFParams())
	if err != nil {
		t.Fatalf("second EncryptWithParams returned error: %v", err)
	}

	if bytes.Equal(first.KDF.Salt, second.KDF.Salt) {
		t.Fatal("EncryptWithParams reused salt")
	}
	if bytes.Equal(first.Nonce, second.Nonce) {
		t.Fatal("EncryptWithParams reused nonce")
	}
	if bytes.Equal(first.Ciphertext, second.Ciphertext) {
		t.Fatal("EncryptWithParams produced identical ciphertext")
	}
}

func testKDFParams() KDFParams {
	return KDFParams{
		Algorithm: KDFArgon2id,
		Time:      1,
		Memory:    8 * 1024,
		Threads:   1,
		KeyLength: 32,
	}
}
