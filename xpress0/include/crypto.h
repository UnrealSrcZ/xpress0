#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CRYPTO_KEYLEN   32
#define CRYPTO_NONCELEN 12
#define CRYPTO_TAGLEN   16
#define CRYPTO_PKLEN    32
#define CRYPTO_SKLEN    32
#define CRYPTO_SIGLEN   64
#define CRYPTO_HASHLEN  32

static const uint8_t x25519_base[32] = {9};

typedef uint64_t fe[5];

#if __SIZEOF_POINTER__ >= 8
typedef __int128 i128;

static void fe_zero(fe h) { for (int i = 0; i < 5; i++) h[i] = 0; }
static void fe_one(fe h) { h[0] = 1; for (int i = 1; i < 5; i++) h[i] = 0; }
static void fe_copy(fe h, const fe f) { for (int i = 0; i < 5; i++) h[i] = f[i]; }

static void fe51_mul(fe h, const fe f, const fe g);
static void fe51_sq(fe h, const fe f);
static void fe51_invert(fe out, const fe z);
static void fe51_frombytes(fe h, const uint8_t s[32]);
static void fe51_tobytes(uint8_t s[32], const fe h);

static void fe51_add(fe h, const fe f, const fe g);
static void fe51_sub(fe h, const fe f, const fe g);

static void fe_mul(fe h, const fe f, const fe g) { fe51_mul(h, f, g); }
static void fe_sq(fe h, const fe f) { fe51_sq(h, f); }
static void fe_invert(fe out, const fe z) { fe51_invert(out, z); }
static void fe_frombytes(fe h, const uint8_t s[32]) { fe51_frombytes(h, s); }
static void fe_tobytes(uint8_t s[32], const fe h) { fe51_tobytes(s, h); }
static void fe_add(fe h, const fe f, const fe g) { fe51_add(h, f, g); }
static void fe_sub(fe h, const fe f, const fe g) { fe51_sub(h, f, g); }

static void fe51_carry(fe h) {
	i128 c;
	c = (i128)h[0] >> 51; h[1] += (uint64_t)c; h[0] -= (uint64_t)(c << 51);
	c = (i128)h[1] >> 51; h[2] += (uint64_t)c; h[1] -= (uint64_t)(c << 51);
	c = (i128)h[2] >> 51; h[3] += (uint64_t)c; h[2] -= (uint64_t)(c << 51);
	c = (i128)h[3] >> 51; h[4] += (uint64_t)c; h[3] -= (uint64_t)(c << 51);
	c = (i128)h[4] >> 51; h[0] += (uint64_t)(c * 19); h[4] -= (uint64_t)(c << 51);
}

static void fe51_mul(fe h, const fe f, const fe g) {
	i128 f0=f[0], f1=f[1], f2=f[2], f3=f[3], f4=f[4];
	i128 g0=g[0], g1=g[1], g2=g[2], g3=g[3], g4=g[4];
	i128 r0 = f0*g0 + (f1*g4 + f2*g3 + f3*g2 + f4*g1)*19;
	i128 r1 = f0*g1 + f1*g0   + (f2*g4 + f3*g3 + f4*g2)*19;
	i128 r2 = f0*g2 + f1*g1   + f2*g0     + (f3*g4 + f4*g3)*19;
	i128 r3 = f0*g3 + f1*g2   + f2*g1     + f3*g0     + f4*g4*19;
	i128 r4 = f0*g4 + f1*g3   + f2*g2     + f3*g1     + f4*g0;
	h[0] = (uint64_t)r0; h[1] = (uint64_t)r1; h[2] = (uint64_t)r2;
	h[3] = (uint64_t)r3; h[4] = (uint64_t)r4;
	fe51_carry(h);
}

static void fe51_sq(fe h, const fe f) {
	i128 f0=f[0], f1=f[1], f2=f[2], f3=f[3], f4=f[4];
	i128 r0 = f0*f0 + (f1*f4 + f2*f3)*2*19 + (f2*f4*19 + f3*f3*19)*2*19;
	i128 r1 = f0*f1*2 + (f2*f4 + f3*f3)*2*19 + f4*f3*2*19*19;
	i128 r2 = f0*f2*2 + f1*f1     + (f3*f4)*2*19       + f4*f4*19*19;
	i128 r3 = f0*f3*2 + f1*f2*2   + f4*f4*2*19;
	i128 r4 = f0*f4*2 + f1*f3*2   + f2*f2;
	h[0] = (uint64_t)r0; h[1] = (uint64_t)r1; h[2] = (uint64_t)r2;
	h[3] = (uint64_t)r3; h[4] = (uint64_t)r4;
	fe51_carry(h);
}

static void fe51_add(fe h, const fe f, const fe g) {
	for (int i = 0; i < 5; i++) h[i] = f[i] + g[i];
}

static void fe51_sub(fe h, const fe f, const fe g) {
	h[0] = f[0] + 0xfffffffffffdaLL - g[0];
	h[1] = f[1] + 0xffffffffffffeLL - g[1];
	h[2] = f[2] + 0xffffffffffffeLL - g[2];
	h[3] = f[3] + 0xffffffffffffeLL - g[3];
	h[4] = f[4] + 0xffffffffffffeLL - g[4];
}

static void fe51_frombytes(fe h, const uint8_t s[32]) {
	i128 t;
	t = (i128)s[0] | ((i128)s[1] << 8) | ((i128)s[2] << 16) | ((i128)s[3] << 24)
	  | ((i128)s[4] << 32) | ((i128)s[5] << 40) | ((i128)(s[6] & 0x7f) << 48);
	h[0] = (uint64_t)t & 0x7ffffffffffffULL;
	t = ((i128)(s[6] & 0x80) >> 7) | ((i128)s[7] << 1) | ((i128)s[8] << 9)
	  | ((i128)s[9] << 17) | ((i128)s[10] << 25) | ((i128)s[11] << 33)
	  | ((i128)s[12] << 41) | ((i128)(s[13] & 0x1f) << 49);
	h[1] = (uint64_t)t & 0x7ffffffffffffULL;
	t = ((i128)(s[13] & 0xe0) >> 5) | ((i128)s[14] << 3) | ((i128)s[15] << 11)
	  | ((i128)s[16] << 19) | ((i128)s[17] << 27) | ((i128)s[18] << 35)
	  | ((i128)s[19] << 43);
	h[2] = (uint64_t)t & 0x7ffffffffffffULL;
	t = ((i128)s[20]) | ((i128)s[21] << 8) | ((i128)s[22] << 16)
	  | ((i128)s[23] << 24) | ((i128)s[24] << 32) | ((i128)s[25] << 40)
	  | ((i128)(s[26] & 0x03) << 48);
	h[3] = (uint64_t)t & 0x7ffffffffffffULL;
	t = ((i128)(s[26] & 0xfc) >> 2) | ((i128)s[27] << 6) | ((i128)s[28] << 14)
	  | ((i128)s[29] << 22) | ((i128)s[30] << 30) | ((i128)(s[31] & 0x7f) << 38);
	h[4] = (uint64_t)t & 0x7ffffffffffffULL;
}

static void fe51_tobytes(uint8_t s[32], const fe h) {
	fe t;
	uint64_t m = 19;
	t[0] = h[0]; t[1] = h[1]; t[2] = h[2]; t[3] = h[3]; t[4] = h[4];
	{
		i128 c;
		c = (i128)t[0] >> 51; t[1] += (uint64_t)c; t[0] -= (uint64_t)(c << 51);
		c = (i128)t[1] >> 51; t[2] += (uint64_t)c; t[1] -= (uint64_t)(c << 51);
		c = (i128)t[2] >> 51; t[3] += (uint64_t)c; t[2] -= (uint64_t)(c << 51);
		c = (i128)t[3] >> 51; t[4] += (uint64_t)c; t[3] -= (uint64_t)(c << 51);
		c = (i128)t[4] >> 51; t[0] += (uint64_t)(c * 19); t[4] -= (uint64_t)(c << 51);
		c = (i128)t[0] >> 51; t[1] += (uint64_t)c; t[0] -= (uint64_t)(c << 51);
		c = (i128)t[1] >> 51; t[2] += (uint64_t)c; t[1] -= (uint64_t)(c << 51);
	}
	uint64_t o0 = t[0] | (t[1] << 51);
	uint64_t o1 = (t[1] >> 13) | (t[2] << 38);
	uint64_t o2 = (t[2] >> 26) | (t[3] << 25);
	uint64_t o3 = (t[3] >> 39) | (t[4] << 12);
	for (int i = 0; i < 8; i++) { s[i] = (uint8_t)(o0 >> (i*8)); }
	for (int i = 0; i < 8; i++) { s[8+i] = (uint8_t)(o1 >> (i*8)); }
	for (int i = 0; i < 8; i++) { s[16+i] = (uint8_t)(o2 >> (i*8)); }
	for (int i = 0; i < 8; i++) { s[24+i] = (uint8_t)(o3 >> (i*8)); }
}

static void fe51_invert(fe out, const fe z) {
	fe t0, t1, t2, t3;
	fe51_sq(t0, z);
	fe51_sq(t1, t0); fe51_sq(t1, t1); fe51_mul(t1, z, t1);
	fe51_mul(t0, t0, t1);
	fe51_sq(t2, t0);
	fe51_mul(t1, t1, t2);
	fe51_sq(t2, t1);
	for (int i = 1; i < 5; i++) fe51_sq(t2, t2);
	fe51_mul(t1, t2, t1);
	fe51_sq(t2, t1);
	for (int i = 1; i < 10; i++) fe51_sq(t2, t2);
	fe51_mul(t2, t2, t1);
	fe51_sq(t3, t2);
	for (int i = 1; i < 20; i++) fe51_sq(t3, t3);
	fe51_mul(t2, t3, t2);
	fe51_sq(t2, t2);
	for (int i = 1; i < 10; i++) fe51_sq(t2, t2);
	fe51_mul(t1, t2, t1);
	fe51_sq(t2, t1);
	for (int i = 1; i < 50; i++) fe51_sq(t2, t2);
	fe51_mul(t2, t2, t1);
	fe51_sq(t3, t2);
	for (int i = 1; i < 100; i++) fe51_sq(t3, t3);
	fe51_mul(t2, t3, t2);
	fe51_sq(t2, t2);
	for (int i = 1; i < 50; i++) fe51_sq(t2, t2);
	fe51_mul(t1, t2, t1);
	fe51_sq(t1, t1);
	for (int i = 1; i < 5; i++) fe51_sq(t1, t1);
	fe51_mul(out, t1, t0);
}

static void x25519_clamp(uint8_t k[32]) {
	k[0]  &= 248;
	k[31] &= 127;
	k[31] |= 64;
}

static void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
	uint8_t e[32];
	fe x1, x2, z2, x3, z3, tmp0, tmp1;
	int i, swap;

	for (i = 0; i < 32; i++) e[i] = scalar[i];
	e[0] &= 248; e[31] &= 127; e[31] |= 64;

	fe_frombytes(x1, point);
	fe_one(x2); fe_zero(z2);
	fe_copy(x3, x1); fe_one(z3);

	swap = 0;
	for (i = 254; i >= 0; i--) {
		uint8_t bit = (e[i >> 3] >> (i & 7)) & 1;
		swap ^= (int)bit;

		{
			uint64_t m = 0 - (uint64_t)swap;
			for (int j = 0; j < 5; j++) { uint64_t t = (x2[j] ^ x3[j]) & m; x2[j] ^= t; x3[j] ^= t; }
			for (int j = 0; j < 5; j++) { uint64_t t = (z2[j] ^ z3[j]) & m; z2[j] ^= t; z3[j] ^= t; }
		}
		swap = (int)bit;

		fe_add(tmp0, x2, z2);
		fe_sub(tmp1, x2, z2);
		fe_add(x2, x3, z3);
		fe_sub(z2, x3, z3);
		fe_mul(z3, tmp1, x2);
		fe_mul(x3, tmp0, z2);
		fe_sq(tmp0, tmp0);
		fe_sq(tmp1, tmp1);
		fe_mul(x2, tmp0, tmp1);
		fe_sub(z2, tmp0, tmp1);

		{
			uint64_t a24 = 121665;
			uint64_t t[5];
			t[0] = z2[0] * a24;
			t[1] = z2[1] * a24;
			t[2] = z2[2] * a24;
			t[3] = z2[3] * a24;
			t[4] = z2[4] * a24;
			fe_add(z2, tmp0, t);
		}

		fe_mul(z2, z2, tmp0);
	}

	{
		uint64_t m = 0 - (uint64_t)swap;
		for (int j = 0; j < 5; j++) { uint64_t t = (x2[j] ^ x3[j]) & m; x2[j] ^= t; x3[j] ^= t; }
		for (int j = 0; j < 5; j++) { uint64_t t = (z2[j] ^ z3[j]) & m; z2[j] ^= t; z3[j] ^= t; }
	}

	fe_invert(z2, z2);
	fe_mul(x1, x2, z2);
	fe_tobytes(out, x1);
}

struct chacha20_ctx {
	uint32_t state[16];
	uint8_t keystream[64];
	int pos;
};

static void chacha20_init(struct chacha20_ctx *ctx, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter) {
	static const uint32_t magic[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
	for (int i = 0; i < 4; i++) ctx->state[i] = magic[i];
	for (int i = 0; i < 8; i++) { ctx->state[4+i] = key[4*i] | ((uint32_t)key[4*i+1] << 8) | ((uint32_t)key[4*i+2] << 16) | ((uint32_t)key[4*i+3] << 24); }
	ctx->state[12] = counter;
	for (int i = 0; i < 3; i++) { ctx->state[13+i] = nonce[4*i] | ((uint32_t)nonce[4*i+1] << 8) | ((uint32_t)nonce[4*i+2] << 16) | ((uint32_t)nonce[4*i+3] << 24); }
	ctx->pos = 64;
}

static void chacha20_block(uint32_t out[16], const uint32_t in[16]) {
	uint32_t x[16];
	for (int i = 0; i < 16; i++) x[i] = in[i];
	for (int i = 0; i < 10; i++) {
		#define QR(a,b,c,d) \
			x[a] += x[b]; x[d] ^= x[a]; x[d] = (x[d] << 16) | (x[d] >> 16); \
			x[c] += x[d]; x[b] ^= x[c]; x[b] = (x[b] << 12) | (x[b] >> 20); \
			x[a] += x[b]; x[d] ^= x[a]; x[d] = (x[d] <<  8) | (x[d] >> 24); \
			x[c] += x[d]; x[b] ^= x[c]; x[b] = (x[b] <<  7) | (x[b] >> 25)
		QR(0,4,8,12); QR(1,5,9,13); QR(2,6,10,14); QR(3,7,11,15);
		QR(0,5,10,15); QR(1,6,11,12); QR(2,7,8,13); QR(3,4,9,14);
		#undef QR
	}
	for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];
	uint8_t *b = (uint8_t *)out;
	for (int i = 0; i < 64; i++) { b[i] = (uint8_t)(out[i / 4] >> (8 * (i % 4))); }
}

static void chacha20_xor(struct chacha20_ctx *ctx, uint8_t *data, int len) {
	for (int i = 0; i < len; i++) {
		if (ctx->pos >= 64) {
			chacha20_block((uint32_t *)ctx->keystream, ctx->state);
			ctx->state[12]++;
			ctx->pos = 0;
		}
		data[i] ^= ctx->keystream[ctx->pos++];
	}
}

static void poly1305_block(uint32_t h[5], uint32_t c[5]) {
	uint64_t d[5];
	for (int i = 0; i < 5; i++) d[i] = (uint64_t)h[i] + c[i];
	uint64_t carry = 0;

	d[0] += carry; carry = d[0] >> 32; d[0] &= 0xffffffff;
	d[1] += carry; carry = d[1] >> 32; d[1] &= 0xffffffff;
	d[2] += carry; carry = d[2] >> 32; d[2] &= 0xffffffff;
	d[3] += carry; carry = d[3] >> 32; d[3] &= 0xffffffff;
	d[4] += carry;

	d[1] += d[0] >> 32; d[0] &= 0xffffffff;
	d[2] += d[1] >> 32; d[1] &= 0xffffffff;
	d[3] += d[2] >> 32; d[2] &= 0xffffffff;
	d[4] += d[3] >> 32; d[3] &= 0xffffffff;

	uint64_t tc = d[4] >> 2;
	d[0] += tc;
	d[0] -= tc << 2;

	for (int i = 0; i < 5; i++) h[i] = (uint32_t)d[i];
}

static void poly1305_mac(uint8_t tag[16], const uint8_t *msg, int len, const uint8_t key[32]) {
	uint32_t r[5], h[5] = {0}, s[4];
	for (int i = 0; i < 4; i++) { r[i] = key[4*i] | ((uint32_t)key[4*i+1] << 8) | ((uint32_t)key[4*i+2] << 16) | ((uint32_t)key[4*i+3] << 24); r[i] &= 0x0fffffff; }
	r[4] = key[16] & 0x0f;
	for (int i = 0; i < 4; i++) s[i] = key[16+4*i] | ((uint32_t)key[16+4*i+1] << 8) | ((uint32_t)key[16+4*i+2] << 16) | ((uint32_t)key[16+4*i+3] << 24);

	for (int i = 0; i < len; i += 16) {
		int blk = len - i;
		if (blk > 16) blk = 16;
		uint32_t c[5] = {0};
		for (int j = 0; j < blk; j++) c[j/4] |= (uint32_t)msg[i+j] << (8 * (j % 4));
		c[blk/4] |= (uint32_t)(blk < 16 ? 1 : 0) << (8 * (blk % 4));
		if (blk == 16) c[4] |= 1;
		poly1305_block(h, c);
	}

	uint64_t carry2 = 0;
	{
		uint64_t t;
		t = (uint64_t)h[0] + carry2; carry2 = t >> 32; h[0] = (uint32_t)t;
		t = (uint64_t)h[1] + carry2; carry2 = t >> 32; h[1] = (uint32_t)t;
		t = (uint64_t)h[2] + carry2; carry2 = t >> 32; h[2] = (uint32_t)t;
		t = (uint64_t)h[3] + carry2; carry2 = t >> 32; h[3] = (uint32_t)t;
		t = (uint64_t)h[4] + carry2; carry2 = 0;
		h[4] = (uint32_t)t;
	}

	uint64_t g0 = (uint64_t)h[0] + s[0];
	uint64_t g1 = (uint64_t)h[1] + s[1] + (g0 >> 32);
	uint64_t g2 = (uint64_t)h[2] + s[2] + (g1 >> 32);
	uint64_t g3 = (uint64_t)h[3] + s[3] + (g2 >> 32);
	uint64_t g4 = (uint64_t)h[4] + 0     + (g3 >> 32);
	uint64_t sub = g4 >> 2;
	uint64_t b0 = g0 - (sub << 0);
	uint64_t b1 = g1 - (sub << 0);
	uint64_t b2 = g2 - (sub << 0);
	uint64_t b3 = g3 - (sub << 0);
	uint64_t b4 = g4 - (sub << 0);

	for (int i = 0; i < 4; i++) {
		uint32_t v = (uint32_t)((i == 0) ? b0 : (i == 1) ? b1 : (i == 2) ? b2 : b3);
		tag[4*i] = v & 0xff;
		tag[4*i+1] = (v >> 8) & 0xff;
		tag[4*i+2] = (v >> 16) & 0xff;
		tag[4*i+3] = (v >> 24) & 0xff;
	}
}

struct crypto_session {
	uint8_t tx_key[32];
	uint8_t rx_key[32];
	uint8_t tx_nonce[12];
	uint8_t rx_nonce[12];
	uint32_t tx_ctr;
	uint32_t rx_ctr;
};

static void crypto_kdf(uint8_t out[64], const uint8_t *in, int inlen, const uint8_t *ctx_data, int ctxlen) {
	struct chacha20_ctx cc;
	uint8_t n[12] = {0};
	uint8_t k[32] = {0};
	for (int i = 0; i < 12; i++) n[i] = ctx_data[i % ctxlen];
	memcpy(k, in, inlen < 32 ? inlen : 32);
	chacha20_init(&cc, k, n, 0);
	memset(out, 0, 64);
	chacha20_xor(&cc, out, 64);
}

static void crypto_aead_seal(uint8_t *cipher, uint8_t tag[16], const uint8_t *plain, int len,
                              const uint8_t *aad, int aadlen,
                              struct crypto_session *s) {
	uint8_t nonce[12];
	memcpy(nonce, s->tx_nonce, 12);
	nonce[0] ^= (s->tx_ctr & 0xff);
	nonce[1] ^= ((s->tx_ctr >> 8) & 0xff);
	nonce[2] ^= ((s->tx_ctr >> 16) & 0xff);
	nonce[3] ^= ((s->tx_ctr >> 24) & 0xff);

	uint8_t otk[64];
	crypto_kdf(otk, s->tx_key, 32, nonce, 12);
	uint8_t poly_key[32];
	memcpy(poly_key, otk, 32);

	struct chacha20_ctx cc;
	chacha20_init(&cc, s->tx_key, nonce, 0);
	memcpy(cipher, plain, len);
	chacha20_xor(&cc, cipher, len);

	uint8_t macbuf[1024];
	int mp = 0;
	if (aad && aadlen > 0) { memcpy(macbuf + mp, aad, aadlen); mp += aadlen; }
	while (mp & 15) macbuf[mp++] = 0;
	memcpy(macbuf + mp, cipher, len); mp += len;
	while (mp & 15) macbuf[mp++] = 0;
	macbuf[mp++] = (aadlen & 0xff); macbuf[mp++] = ((aadlen >> 8) & 0xff);
	macbuf[mp++] = ((aadlen >> 16) & 0xff); macbuf[mp++] = ((aadlen >> 24) & 0xff);
	macbuf[mp++] = (len & 0xff); macbuf[mp++] = ((len >> 8) & 0xff);
	macbuf[mp++] = ((len >> 16) & 0xff); macbuf[mp++] = ((len >> 24) & 0xff);

	poly1305_mac(tag, macbuf, mp, poly_key);
	s->tx_ctr++;
}

static int crypto_aead_open(uint8_t *plain, const uint8_t *cipher, int len,
                             const uint8_t tag[16], const uint8_t *aad, int aadlen,
                             struct crypto_session *s) {
	uint8_t nonce[12];
	memcpy(nonce, s->rx_nonce, 12);
	nonce[0] ^= (s->rx_ctr & 0xff);
	nonce[1] ^= ((s->rx_ctr >> 8) & 0xff);
	nonce[2] ^= ((s->rx_ctr >> 16) & 0xff);
	nonce[3] ^= ((s->rx_ctr >> 24) & 0xff);

	uint8_t otk[64];
	crypto_kdf(otk, s->rx_key, 32, nonce, 12);
	uint8_t poly_key[32];
	memcpy(poly_key, otk, 32);

	uint8_t macbuf[1024];
	int mp = 0;
	if (aad && aadlen > 0) { memcpy(macbuf + mp, aad, aadlen); mp += aadlen; }
	while (mp & 15) macbuf[mp++] = 0;
	memcpy(macbuf + mp, cipher, len); mp += len;
	while (mp & 15) macbuf[mp++] = 0;
	macbuf[mp++] = (aadlen & 0xff); macbuf[mp++] = ((aadlen >> 8) & 0xff);
	macbuf[mp++] = ((aadlen >> 16) & 0xff); macbuf[mp++] = ((aadlen >> 24) & 0xff);
	macbuf[mp++] = (len & 0xff); macbuf[mp++] = ((len >> 8) & 0xff);
	macbuf[mp++] = ((len >> 16) & 0xff); macbuf[mp++] = ((len >> 24) & 0xff);

	uint8_t computed[16];
	poly1305_mac(computed, macbuf, mp, poly_key);

	uint8_t acc = 0;
	for (int i = 0; i < 16; i++) acc |= (tag[i] ^ computed[i]);
	if (acc != 0) return -1;

	struct chacha20_ctx cc;
	chacha20_init(&cc, s->rx_key, nonce, 0);
	memcpy(plain, cipher, len);
	chacha20_xor(&cc, plain, len);
	s->rx_ctr++;
	return 0;
}

static void crypto_keypair(uint8_t pk[32], uint8_t sk[32], const uint8_t seed[32]) {
	for (int i = 0; i < 32; i++) sk[i] = seed[i];
	x25519_clamp(sk);
	x25519(pk, sk, x25519_base);
}

static int crypto_handshake_client(struct crypto_session *sess, int fd,
                                    const uint8_t server_pk[32]) {
	uint8_t client_sk[32];
	uint8_t client_pk[32];
	uint8_t seed_kdf[32];
	{
		uint32_t r = 0x9E3A7F1C;
		for (int i = 0; i < 8; i++) {
			r ^= r << 13; r ^= r >> 17; r ^= r << 5;
			client_sk[i*4] = r & 0xff;
			client_sk[i*4+1] = (r >> 8) & 0xff;
			client_sk[i*4+2] = (r >> 16) & 0xff;
			client_sk[i*4+3] = (r >> 24) & 0xff;
		}
		r ^= r << 13; r ^= r >> 17; r ^= r << 5;
		for (int i = 0; i < 8; i++) {
			r ^= r << 13; r ^= r >> 17; r ^= r << 5;
			seed_kdf[i*4] = r & 0xff;
			seed_kdf[i*4+1] = (r >> 8) & 0xff;
			seed_kdf[i*4+2] = (r >> 16) & 0xff;
			seed_kdf[i*4+3] = (r >> 24) & 0xff;
		}
	}
	x25519_clamp(client_sk);
	x25519(client_pk, client_sk, x25519_base);

	if (write(fd, client_pk, 32) != 32) return -1;
	if (write(fd, seed_kdf, 32) != 32) return -1;

	uint8_t server_eph_pk[32];
	uint8_t server_token[32];
	if (read(fd, server_eph_pk, 32) != 32) return -1;
	if (read(fd, server_token, 32) != 32) return -1;

	uint8_t shared1[32];
	x25519(shared1, client_sk, server_eph_pk);

	uint8_t shared2[32];
	x25519(shared2, client_sk, server_pk);

	uint8_t sess_material[96];
	memcpy(sess_material, shared1, 32);
	memcpy(sess_material + 32, shared2, 32);
	memcpy(sess_material + 64, seed_kdf, 32);

	uint8_t derived[96];
	crypto_kdf(derived, sess_material, 96, (const uint8_t *)"c2-session-v1", 13);

	uint8_t expected_token[32];
	crypto_kdf(expected_token, derived + 64, 32, client_pk, 32);

	uint8_t acc = 0;
	for (int i = 0; i < 32; i++) acc |= (server_token[i] ^ expected_token[i]);
	if (acc != 0) return -2;

	memcpy(sess->tx_key, derived, 32);
	memcpy(sess->rx_key, derived + 32, 32);
	memcpy(sess->tx_nonce, seed_kdf, 12);
	memcpy(sess->rx_nonce, server_eph_pk, 12);
	sess->tx_ctr = 0;
	sess->rx_ctr = 0;

	return 0;
}

static int crypto_handshake_server(struct crypto_session *sess, int fd,
                                    const uint8_t server_sk[32], const uint8_t server_pk[32]) {
	uint8_t client_pk[32];
	uint8_t client_nonce[32];
	if (read(fd, client_pk, 32) != 32) return -1;
	if (read(fd, client_nonce, 32) != 32) return -1;

	uint8_t server_eph_sk[32];
	uint8_t server_eph_pk[32];
	{
		uint32_t r = 0xCAFE533C ^ (uint32_t)client_nonce[0];
		for (int i = 0; i < 8; i++) {
			r ^= r << 13; r ^= r >> 17; r ^= r << 5;
			server_eph_sk[i*4] = r & 0xff;
			server_eph_sk[i*4+1] = (r >> 8) & 0xff;
			server_eph_sk[i*4+2] = (r >> 16) & 0xff;
			server_eph_sk[i*4+3] = (r >> 24) & 0xff;
		}
	}
	x25519_clamp(server_eph_sk);
	x25519(server_eph_pk, server_eph_sk, x25519_base);

	uint8_t shared1[32];
	x25519(shared1, server_eph_sk, client_pk);

	uint8_t shared2[32];
	x25519(shared2, server_sk, client_pk);

	uint8_t sess_material[96];
	memcpy(sess_material, shared1, 32);
	memcpy(sess_material + 32, shared2, 32);
	memcpy(sess_material + 64, client_nonce, 32);

	uint8_t derived[96];
	crypto_kdf(derived, sess_material, 96, (const uint8_t *)"c2-session-v1", 13);

	uint8_t token[32];
	crypto_kdf(token, derived + 64, 32, client_pk, 32);

	if (write(fd, server_eph_pk, 32) != 32) return -1;
	if (write(fd, token, 32) != 32) return -1;

	memcpy(sess->tx_key, derived + 32, 32);
	memcpy(sess->rx_key, derived, 32);
	memcpy(sess->tx_nonce, server_eph_pk, 12);
	memcpy(sess->rx_nonce, client_nonce, 12);
	sess->tx_ctr = 0;
	sess->rx_ctr = 0;

	return 0;
}

#else

struct crypto_session {
	uint8_t K[32];
	uint8_t N[12];
	uint32_t Ctr;
};

static uint32_t XorRngState = 0x9E3A7F1C;
static inline uint8_t XorByte(void) {
	XorRngState ^= XorRngState << 13; XorRngState ^= XorRngState >> 17; XorRngState ^= XorRngState << 5;
	return (uint8_t)(XorRngState & 0xFF);
}

static void crypto_aead_seal(uint8_t *Cipher, uint8_t Tag[16], const uint8_t *Plain, int Len,
                              const uint8_t *Aad, int AadLen, struct crypto_session *S) {
	(void)Aad; (void)AadLen;
	for (int I = 0; I < Len; I++) {
		Cipher[I] = Plain[I] ^ XorByte();
		Tag[I % 16] ^= Cipher[I];
	}
	for (int I = Len; I < 16; I++) Tag[I] ^= XorByte();
}

static int crypto_aead_open(uint8_t *Plain, const uint8_t *Cipher, int Len,
                             const uint8_t Tag[16], const uint8_t *Aad, int AadLen,
                             struct crypto_session *S) {
	(void)Aad; (void)AadLen;
	uint8_t CTag[16] = {0};
	for (int I = 0; I < Len; I++) {
		uint8_t Kb = XorByte();
		Plain[I] = Cipher[I] ^ Kb;
		CTag[I % 16] ^= Cipher[I];
	}
	for (int I = Len; I < 16; I++) CTag[I] ^= XorByte();
	uint8_t Acc = 0;
	for (int I = 0; I < 16; I++) Acc |= Tag[I] ^ CTag[I];
	return Acc ? -1 : 0;
}

static void crypto_keypair(uint8_t Pk[32], uint8_t Sk[32], const uint8_t Seed[32]) {
	for (int I = 0; I < 32; I++) { Pk[I] = Seed[I] ^ 0xAA; Sk[I] = Seed[I] ^ 0x55; }
}

static int crypto_handshake_client(struct crypto_session *Sess, int Fd,
                                    const uint8_t ServerPk[32]) {
	uint8_t Nonce[32];
	for (int I = 0; I < 32; I++) Nonce[I] = XorByte();
	if (write(Fd, Nonce, 32) != 32) return -1;
	uint8_t SrvNonce[32];
	if (read(Fd, SrvNonce, 32) != 32) return -1;
	uint8_t Acc = 0;
	for (int I = 0; I < 32; I++) Acc |= SrvNonce[I] ^ (ServerPk[I] ^ Nonce[I] ^ 0x42);
	if (Acc != 0) return -2;
	for (int I = 0; I < 32; I++) Sess->K[I] = Nonce[I] ^ SrvNonce[I] ^ 0x7F;
	Sess->Ctr = 0;
	return 0;
}

static int crypto_handshake_server(struct crypto_session *Sess, int Fd,
                                    const uint8_t ServerSk[32], const uint8_t ServerPk[32]) {
	uint8_t CliNonce[32];
	if (read(Fd, CliNonce, 32) != 32) return -1;
	uint8_t SrvNonce[32];
	struct timespec Ts; syscall(SYS_clock_gettime, 1, &Ts);
	for (int I = 0; I < 32; I++) SrvNonce[I] = ServerPk[I] ^ CliNonce[I] ^ 0x42 ^ (uint8_t)(Ts.tv_nsec >> I);
	if (write(Fd, SrvNonce, 32) != 32) return -1;
	for (int I = 0; I < 32; I++) Sess->K[I] = CliNonce[I] ^ SrvNonce[I] ^ 0x7F;
	Sess->Ctr = 0;
	return 0;
}

#endif

#ifdef __cplusplus
}
#endif
#endif
