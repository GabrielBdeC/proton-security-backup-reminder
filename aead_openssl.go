package main

/*
#cgo pkg-config: openssl
#include <stdlib.h>
#include <openssl/evp.h>

int chacha20poly1305_seal(unsigned char *out, const unsigned char *key, const unsigned char *nonce, const unsigned char *in, int inlen) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1) { EVP_CIPHER_CTX_free(ctx); return -2; }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) { EVP_CIPHER_CTX_free(ctx); return -3; }
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) { EVP_CIPHER_CTX_free(ctx); return -4; }
    if (inlen > 0) {
        if (EVP_EncryptUpdate(ctx, out, &len, in, inlen) != 1) { EVP_CIPHER_CTX_free(ctx); return -5; }
        total += len;
    }
    if (EVP_EncryptFinal_ex(ctx, out + total, &len) != 1) { EVP_CIPHER_CTX_free(ctx); return -6; }
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + total) != 1) { EVP_CIPHER_CTX_free(ctx); return -7; }
    total += 16;
    EVP_CIPHER_CTX_free(ctx);
    return total;
}

int chacha20poly1305_open(unsigned char *out, const unsigned char *key, const unsigned char *nonce, const unsigned char *in, int inlen) {
    if (inlen < 16) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -2;
    int len = 0, total = 0;
    int cipherLen = inlen - 16;
    const unsigned char *tag = in + cipherLen;
    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1) { EVP_CIPHER_CTX_free(ctx); return -3; }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) { EVP_CIPHER_CTX_free(ctx); return -4; }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) { EVP_CIPHER_CTX_free(ctx); return -5; }
    if (cipherLen > 0) {
        if (EVP_DecryptUpdate(ctx, out, &len, in, cipherLen) != 1) { EVP_CIPHER_CTX_free(ctx); return -6; }
        total += len;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void*)tag) != 1) { EVP_CIPHER_CTX_free(ctx); return -7; }
    if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1) { EVP_CIPHER_CTX_free(ctx); return -8; }
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    return total;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

func chacha20Poly1305Seal(key, nonce, plaintext []byte) ([]byte, error) {
	if len(key) != 32 || len(nonce) != 12 {
		return nil, errors.New("invalid chacha20-poly1305 key or nonce size")
	}
	out := make([]byte, len(plaintext)+16)
	var inPtr *C.uchar
	if len(plaintext) > 0 {
		inPtr = (*C.uchar)(unsafe.Pointer(&plaintext[0]))
	}
	n := C.chacha20poly1305_seal(
		(*C.uchar)(unsafe.Pointer(&out[0])),
		(*C.uchar)(unsafe.Pointer(&key[0])),
		(*C.uchar)(unsafe.Pointer(&nonce[0])),
		inPtr,
		C.int(len(plaintext)),
	)
	if n < 0 {
		return nil, fmt.Errorf("openssl chacha20-poly1305 seal failed: %d", int(n))
	}
	return out[:int(n)], nil
}

func chacha20Poly1305Open(key, nonce, ciphertext []byte) ([]byte, error) {
	if len(key) != 32 || len(nonce) != 12 {
		return nil, errors.New("invalid chacha20-poly1305 key or nonce size")
	}
	if len(ciphertext) < 16 {
		return nil, errors.New("ciphertext too short")
	}
	out := make([]byte, len(ciphertext)-16)
	var outPtr *C.uchar
	if len(out) > 0 {
		outPtr = (*C.uchar)(unsafe.Pointer(&out[0]))
	}
	n := C.chacha20poly1305_open(
		outPtr,
		(*C.uchar)(unsafe.Pointer(&key[0])),
		(*C.uchar)(unsafe.Pointer(&nonce[0])),
		(*C.uchar)(unsafe.Pointer(&ciphertext[0])),
		C.int(len(ciphertext)),
	)
	if n < 0 {
		return nil, fmt.Errorf("openssl chacha20-poly1305 open failed: %d", int(n))
	}
	return out[:int(n)], nil
}
