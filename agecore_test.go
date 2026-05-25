package main

import (
	"bytes"
	"testing"
)

func TestBech32RoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 32)
	s, err := bech32Encode("age", data)
	if err != nil {
		t.Fatal(err)
	}
	hrp, got, err := bech32Decode(s)
	if err != nil {
		t.Fatal(err)
	}
	if hrp != "age" || !bytes.Equal(got, data) {
		t.Fatalf("bad roundtrip")
	}
}

func TestAgeEncryptDecryptSelf(t *testing.T) {
	id, err := generateAgeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := parseAgeRecipient(id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("secret backup data\n"), 9000)
	var enc bytes.Buffer
	if err := ageEncrypt(&enc, bytes.NewReader(plain), rec); err != nil {
		t.Fatal(err)
	}
	dec, err := decryptAgeForSelfTest(bytes.NewReader(enc.Bytes()), id.String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("decrypt mismatch")
	}
}
