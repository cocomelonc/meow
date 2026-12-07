/* 
 * hack.c - Paillier payload encryption/decryption
 * author: @cocomelonc
 * https://cocomelonc.github.io/malware/2026/12/07/malware-cryptography-49.html
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>


#define P 17u
#define Q 19u
#define N (P * Q)
#define N2 (N * N)
#define LAMBDA 144u
#define G (N + 1u)
#define MU 83u
#define PAYLOAD_SIZE (sizeof(payload) - 1u)

static const uint8_t payload[] =
  "\xfc\x48\x81\xe4\xf0\xff\xff\xff\xe8\xd0\x00\x00\x00\x41"
  "\x51\x41\x50\x52\x51\x56\x48\x31\xd2\x65\x48\x8b\x52\x60"
  "\x3e\x48\x8b\x52\x18\x3e\x48\x8b\x52\x20\x3e\x48\x8b\x72"
  "\x50\x3e\x48\x0f\xb7\x4a\x4a\x4d\x31\xc9\x48\x31\xc0\xac"
  "\x3c\x61\x7c\x02\x2c\x20\x41\xc1\xc9\x0d\x41\x01\xc1\xe2"
  "\xed\x52\x41\x51\x3e\x48\x8b\x52\x20\x3e\x8b\x42\x3c\x48"
  "\x01\xd0\x3e\x8b\x80\x88\x00\x00\x00\x48\x85\xc0\x74\x6f"
  "\x48\x01\xd0\x50\x3e\x8b\x48\x18\x3e\x44\x8b\x40\x20\x49"
  "\x01\xd0\xe3\x5c\x48\xff\xc9\x3e\x41\x8b\x34\x88\x48\x01"
  "\xd6\x4d\x31\xc9\x48\x31\xc0\xac\x41\xc1\xc9\x0d\x41\x01"
  "\xc1\x38\xe0\x75\xf1\x3e\x4c\x03\x4c\x24\x08\x45\x39\xd1"
  "\x75\xd6\x58\x3e\x44\x8b\x40\x24\x49\x01\xd0\x66\x3e\x41"
  "\x8b\x0c\x48\x3e\x44\x8b\x40\x1c\x49\x01\xd0\x3e\x41\x8b"
  "\x04\x88\x48\x01\xd0\x41\x58\x41\x58\x5e\x59\x5a\x41\x58"
  "\x41\x59\x41\x5a\x48\x83\xec\x20\x41\x52\xff\xe0\x58\x41"
  "\x59\x5a\x3e\x48\x8b\x12\xe9\x49\xff\xff\xff\x5d\x49\xc7"
  "\xc1\x00\x00\x00\x00\x3e\x48\x8d\x95\x1a\x01\x00\x00\x3e"
  "\x4c\x8d\x85\x25\x01\x00\x00\x48\x31\xc9\x41\xba\x45\x83"
  "\x56\x07\xff\xd5\xbb\xe0\x1d\x2a\x0a\x41\xba\xa6\x95\xbd"
  "\x9d\xff\xd5\x48\x83\xc4\x28\x3c\x06\x7c\x0a\x80\xfb\xe0"
  "\x75\x05\xbb\x47\x13\x72\x6f\x6a\x00\x59\x41\x89\xda\xff"
  "\xd5\x4d\x65\x6f\x77\x2d\x6d\x65\x6f\x77\x21\x00\x3d\x5e"
  "\x2e\x2e\x5e\x3d\x00";

static uint64_t mod_pow(uint64_t base, uint32_t exponent, uint64_t modulus) {
  uint64_t result = 1;
  base %= modulus;
  while (exponent > 0) {
    if (exponent & 1u) result = (result * base) % modulus;
    base = (base * base) % modulus;
    exponent >>= 1;
  }
  return result;
}

static uint32_t gcd_u32(uint32_t a, uint32_t b) {
  while (b != 0) {
    uint32_t remainder = a % b;
    a = b;
    b = remainder;
  }
  return a;
}

static uint32_t demo_randomizer(size_t index) {
  uint32_t r = (uint32_t)(index % (N - 1u)) + 1u;
  while (gcd_u32(r, N) != 1u) {
    r++;
    if (r == N) r = 1u;
  }
  return r;
}

static uint32_t encrypt_byte(uint8_t message, uint32_t r) {
  uint64_t message_part = mod_pow(G, message, N2);
  uint64_t random_part = mod_pow(r, N, N2);
  return (uint32_t)((message_part * random_part) % N2);
}

static int decrypt_byte(uint32_t ciphertext, uint8_t *message) {
  uint64_t powered = mod_pow(ciphertext, LAMBDA, N2);
  if (powered == 0 || (powered - 1u) % N != 0) return 0;
  uint64_t l_value = (powered - 1u) / N;
  uint64_t recovered = (l_value * MU) % N;
  if (recovered > 255u) return 0;
  *message = (uint8_t)recovered;
  return 1;
}

static void print_ciphertext(const uint32_t *data, size_t length) {
  for (size_t i = 0; i < length; i++) {
    printf("%05" PRIx32 "%c", data[i],
      (i + 1u) % 8u == 0 || i + 1u == length ? '\n' : ' ');
  }
}

static void print_hex(const char *label, const uint8_t *data, size_t length) {
  printf("%s", label);
  for (size_t i = 0; i < length; i++) {
    printf("%02x", data[i]);
    if ((i + 1u) % 16u == 0 || i + 1u == length) printf("\n");
    else printf(" ");
  }
}


int main(void) {
  uint32_t encrypted[PAYLOAD_SIZE];
  uint8_t recovered[PAYLOAD_SIZE];
  printf("Paillier demo: p=%u q=%u n=%u n^2=%u\n", P, Q, N, N2);
  printf("payload length: %zu bytes\n", (size_t)PAYLOAD_SIZE);

  for (size_t i = 0; i < PAYLOAD_SIZE; i++)
    encrypted[i] = encrypt_byte(payload[i], demo_randomizer(i));

  puts("encrypted payload (one Paillier ciphertext per byte):");
  print_ciphertext(encrypted, PAYLOAD_SIZE);

  for (size_t i = 0; i < PAYLOAD_SIZE; i++) {
    if (!decrypt_byte(encrypted[i], &recovered[i])) {
      fprintf(stderr, "decryption failed at byte %zu\n", i);
      return 1;
    }
  }
  if (memcmp(recovered, payload, PAYLOAD_SIZE) != 0) {
    fputs("payload round-trip failed\n", stderr);
    return 1;
  }

  print_hex("recovered payload: ", recovered, PAYLOAD_SIZE);
  printf("payload decryption: OK (%zu bytes)\n", (size_t)PAYLOAD_SIZE);

  uint32_t c_m = encrypt_byte((uint8_t)'M', 2u);
  uint32_t c_e = encrypt_byte((uint8_t)'e', 3u);
  uint32_t c_sum = (uint32_t)(((uint64_t)c_m * c_e) % N2);
  uint8_t sum = 0;
  if (!decrypt_byte(c_sum, &sum) || sum != (uint8_t)('M' + 'e')) {
    fputs("homomorphic addition failed\n", stderr);
    return 1;
  }
  printf("homomorphic sum: %u + %u = %u\n", (unsigned)'M',
    (unsigned)'e', (unsigned)sum);
  return 0;
}
