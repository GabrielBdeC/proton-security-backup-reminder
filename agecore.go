package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	ageIntro       = "age-encryption.org/v1\n"
	x25519Label    = "age-encryption.org/v1/X25519"
	fileKeySize    = 16
	streamNonceLen = 16
	chunkSize      = 64 * 1024
)

var rawB64 = base64.RawStdEncoding.Strict()

type ageIdentity struct {
	private *ecdh.PrivateKey
	public  []byte
}

type ageRecipient struct {
	public []byte
}

func generateAgeIdentity() (*ageIdentity, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ageIdentity{private: priv, public: priv.PublicKey().Bytes()}, nil
}

func parseAgeRecipient(s string) (*ageRecipient, error) {
	hrp, data, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if hrp != "age" {
		return nil, fmt.Errorf("recipient age inválido: prefixo %q", hrp)
	}
	if len(data) != 32 {
		return nil, fmt.Errorf("recipient age inválido: tamanho %d", len(data))
	}
	return &ageRecipient{public: append([]byte(nil), data...)}, nil
}

func parseAgeIdentity(s string) (*ageIdentity, error) {
	hrp, data, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if hrp != "age-secret-key-" {
		return nil, fmt.Errorf("identity age inválida: prefixo %q", hrp)
	}
	if len(data) != 32 {
		return nil, fmt.Errorf("identity age inválida: tamanho %d", len(data))
	}
	priv, err := ecdh.X25519().NewPrivateKey(data)
	if err != nil {
		return nil, err
	}
	return &ageIdentity{private: priv, public: priv.PublicKey().Bytes()}, nil
}

func (i *ageIdentity) String() string {
	s, _ := bech32Encode("age-secret-key-", i.private.Bytes())
	return strings.ToUpper(s)
}

func (i *ageIdentity) Recipient() string {
	s, _ := bech32Encode("age", i.public)
	return s
}

func ensureKeyPair() (KeyInfo, error) {
	identityPath, recipientPath, err := keyPaths()
	if err != nil {
		return KeyInfo{}, err
	}
	if err := os.MkdirAll(filepath.Dir(identityPath), 0700); err != nil {
		return KeyInfo{}, err
	}

	if identityBytes, err := os.ReadFile(identityPath); err == nil && len(strings.TrimSpace(string(identityBytes))) > 0 {
		id, perr := parseAgeIdentity(strings.TrimSpace(string(identityBytes)))
		if perr == nil {
			recipient := id.Recipient()
			_ = os.WriteFile(recipientPath, []byte(recipient+"\n"), 0644)
			return KeyInfo{IdentityPath: identityPath, RecipientPath: recipientPath, Recipient: recipient}, nil
		}
	}

	identity, err := generateAgeIdentity()
	if err != nil {
		return KeyInfo{}, err
	}
	identityText := identity.String() + "\n"
	recipientText := identity.Recipient() + "\n"
	if err := os.WriteFile(identityPath, []byte(identityText), 0600); err != nil {
		return KeyInfo{}, err
	}
	if err := os.WriteFile(recipientPath, []byte(recipientText), 0644); err != nil {
		return KeyInfo{}, err
	}
	return KeyInfo{IdentityPath: identityPath, RecipientPath: recipientPath, Recipient: strings.TrimSpace(recipientText), Created: true}, nil
}

type KeyInfo struct {
	IdentityPath  string
	RecipientPath string
	Recipient     string
	Created       bool
}

func readRecipient() (*ageRecipient, string, error) {
	_, recipientPath, err := keyPaths()
	if err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(recipientPath)
	if err != nil {
		return nil, "", fmt.Errorf("configure a criptografia primeiro: %w", err)
	}
	recipientText := strings.TrimSpace(string(b))
	recipient, err := parseAgeRecipient(recipientText)
	if err != nil {
		return nil, "", err
	}
	return recipient, recipientText, nil
}

func hkdfSHA256(secret, salt, info []byte, size int) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	prk := mac.Sum(nil)
	var out []byte
	var t []byte
	counter := byte(1)
	for len(out) < size {
		mac = hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:size]
}

func ageEncrypt(dst io.Writer, src io.Reader, recipient *ageRecipient) error {
	fileKey := make([]byte, fileKeySize)
	if _, err := rand.Read(fileKey); err != nil {
		return err
	}
	stanza, err := wrapFileKey(fileKey, recipient)
	if err != nil {
		return err
	}
	headerNoMAC := marshalHeaderWithoutMAC(stanza)
	mac := headerMAC(fileKey, headerNoMAC)
	if _, err := dst.Write([]byte(headerNoMAC + " " + rawB64.EncodeToString(mac) + "\n")); err != nil {
		return err
	}
	payloadNonce := make([]byte, streamNonceLen)
	if _, err := rand.Read(payloadNonce); err != nil {
		return err
	}
	if _, err := dst.Write(payloadNonce); err != nil {
		return err
	}
	streamKey := hkdfSHA256(fileKey, payloadNonce, []byte("payload"), 32)
	return encryptStream(dst, src, streamKey)
}

type ageStanza struct {
	Type string
	Args []string
	Body []byte
}

func wrapFileKey(fileKey []byte, recipient *ageRecipient) (ageStanza, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return ageStanza{}, err
	}
	theirPub, err := ecdh.X25519().NewPublicKey(recipient.public)
	if err != nil {
		return ageStanza{}, err
	}
	shared, err := ephemeral.ECDH(theirPub)
	if err != nil {
		return ageStanza{}, err
	}
	ourPublic := ephemeral.PublicKey().Bytes()
	salt := append(append([]byte{}, ourPublic...), recipient.public...)
	wrappingKey := hkdfSHA256(shared, salt, []byte(x25519Label), 32)
	wrapped, err := chacha20Poly1305Seal(wrappingKey, make([]byte, 12), fileKey)
	if err != nil {
		return ageStanza{}, err
	}
	return ageStanza{Type: "X25519", Args: []string{rawB64.EncodeToString(ourPublic)}, Body: wrapped}, nil
}

func marshalHeaderWithoutMAC(stanza ageStanza) string {
	var b strings.Builder
	b.WriteString(ageIntro)
	b.WriteString("-> ")
	b.WriteString(stanza.Type)
	for _, a := range stanza.Args {
		b.WriteByte(' ')
		b.WriteString(a)
	}
	b.WriteByte('\n')
	writeWrappedB64(&b, stanza.Body)
	b.WriteByte('\n')
	b.WriteString("---")
	return b.String()
}

func writeWrappedB64(b *strings.Builder, data []byte) {
	s := rawB64.EncodeToString(data)
	for len(s) > 64 {
		b.WriteString(s[:64])
		b.WriteByte('\n')
		s = s[64:]
	}
	b.WriteString(s)
}

func headerMAC(fileKey []byte, headerNoMAC string) []byte {
	hmacKey := hkdfSHA256(fileKey, nil, []byte("header"), 32)
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write([]byte(headerNoMAC))
	return mac.Sum(nil)
}

func encryptStream(dst io.Writer, src io.Reader, key []byte) error {
	plain, err := io.ReadAll(src)
	if err != nil {
		return err
	}
	var nonce [12]byte
	if len(plain) == 0 {
		setLastChunkFlag(&nonce)
		ct, err := chacha20Poly1305Seal(key, nonce[:], nil)
		if err != nil {
			return err
		}
		_, err = dst.Write(ct)
		return err
	}
	for pos := 0; pos < len(plain); {
		end := pos + chunkSize
		if end >= len(plain) {
			end = len(plain)
			setLastChunkFlag(&nonce)
		}
		ct, err := chacha20Poly1305Seal(key, nonce[:], plain[pos:end])
		if err != nil {
			return err
		}
		if _, err := dst.Write(ct); err != nil {
			return err
		}
		pos = end
		if pos < len(plain) {
			incNonce(&nonce)
		}
	}
	return nil
}

func incNonce(nonce *[12]byte) {
	for i := len(nonce) - 2; i >= 0; i-- {
		nonce[i]++
		if nonce[i] != 0 {
			break
		} else if i == 0 {
			panic("age stream nonce wrapped")
		}
	}
}

func setLastChunkFlag(nonce *[12]byte) { nonce[len(nonce)-1] = 1 }

// decryptAgeForSelfTest is intentionally not used by the GUI. It exists so the
// build can test that generated backups decrypt with the generated identity.
func decryptAgeForSelfTest(src io.Reader, identityText string) ([]byte, error) {
	id, err := parseAgeIdentity(identityText)
	if err != nil {
		return nil, err
	}
	all, err := io.ReadAll(src)
	if err != nil {
		return nil, err
	}
	parts := bytes.SplitN(all, []byte("\n"), 2)
	if len(parts) < 2 || string(parts[0])+"\n" != ageIntro {
		return nil, errors.New("invalid intro")
	}
	idx := bytes.Index(all, []byte("\n--- "))
	if idx < 0 {
		return nil, errors.New("missing footer")
	}
	headerEnd := bytes.IndexByte(all[idx+1:], '\n')
	if headerEnd < 0 {
		return nil, errors.New("missing footer newline")
	}
	headerEnd += idx + 2
	headerText := string(all[:headerEnd])
	payload := all[headerEnd:]
	lines := strings.Split(headerText, "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[1], "-> X25519 ") {
		return nil, errors.New("unsupported stanza")
	}
	ephB64 := strings.TrimPrefix(lines[1], "-> X25519 ")
	bodyB64 := strings.Join(lines[2:len(lines)-2], "")
	footer := lines[len(lines)-2]
	if !strings.HasPrefix(footer, "--- ") {
		return nil, errors.New("bad footer")
	}
	ephPub, err := rawB64.DecodeString(ephB64)
	if err != nil {
		return nil, err
	}
	wrapped, err := rawB64.DecodeString(bodyB64)
	if err != nil {
		return nil, err
	}
	macBytes, err := rawB64.DecodeString(strings.TrimPrefix(footer, "--- "))
	if err != nil {
		return nil, err
	}
	ephKey, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, err
	}
	shared, err := id.private.ECDH(ephKey)
	if err != nil {
		return nil, err
	}
	salt := append(append([]byte{}, ephPub...), id.public...)
	wrappingKey := hkdfSHA256(shared, salt, []byte(x25519Label), 32)
	fileKey, err := chacha20Poly1305Open(wrappingKey, make([]byte, 12), wrapped)
	if err != nil {
		return nil, err
	}
	noMAC := strings.TrimSuffix(headerText, " "+rawB64.EncodeToString(macBytes)+"\n")
	if !hmac.Equal(headerMAC(fileKey, noMAC), macBytes) {
		return nil, errors.New("bad header mac")
	}
	if len(payload) < streamNonceLen {
		return nil, errors.New("short payload")
	}
	payloadNonce := payload[:streamNonceLen]
	ct := payload[streamNonceLen:]
	streamKey := hkdfSHA256(fileKey, payloadNonce, []byte("payload"), 32)
	return decryptStreamForSelfTest(ct, streamKey)
}

func decryptStreamForSelfTest(ct []byte, key []byte) ([]byte, error) {
	var out bytes.Buffer
	var nonce [12]byte
	pos := 0
	for {
		remaining := len(ct) - pos
		if remaining <= 0 {
			return nil, io.ErrUnexpectedEOF
		}
		if remaining > chunkSize+16 {
			chunk := ct[pos : pos+chunkSize+16]
			pt, err := chacha20Poly1305Open(key, nonce[:], chunk)
			if err != nil {
				return nil, err
			}
			out.Write(pt)
			pos += chunkSize + 16
			incNonce(&nonce)
			continue
		}
		setLastChunkFlag(&nonce)
		pt, err := chacha20Poly1305Open(key, nonce[:], ct[pos:])
		if err != nil {
			return nil, err
		}
		out.Write(pt)
		return out.Bytes(), nil
	}
}

var _ hash.Hash
