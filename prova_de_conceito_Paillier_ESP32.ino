#include <Arduino.h>
#include "mbedtls/bignum.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"


#define MBEDTLS_MPI_CHK(f) do { if( (ret = (f)) != 0 ) goto cleanup; } while(0)

typedef struct {
  mbedtls_mpi n, nsq, g, lambda, mu;
} paillier_key;

struct Parametros {
  int key_bits;
  int k_bits;
  int rng_mode; // 0 = PRNG, 1 = TRNG
};

Parametros lerParametros() {
  Parametros p;
  String input = "";

  Serial.println("\nDigite os parâmetros separados por espaço:");
  Serial.println("Formato: <key_bits> <k_bits> <rng_mode>");
  Serial.println("Exemplo: 512 32 1");
  Serial.println("Onde rng_mode = 0 (PRNG) ou 1 (TRNG)");
  Serial.print("> ");

  // aguarda até o usuário digitar algo e pressionar ENTER
  while (input.length() == 0) {
    if (Serial.available()) {
      input = Serial.readStringUntil('\n'); // lê a linha completa
      input.trim(); // remove espaços e quebras de linha
    }
    delay(10);
  }

  // divide a string por espaços
  int primeiroEspaco = input.indexOf(' ');
  int segundoEspaco = input.indexOf(' ', primeiroEspaco + 1);

  if (primeiroEspaco == -1 || segundoEspaco == -1) {
    Serial.println("Entrada inválida! Use o formato: 512 32 1");
    return lerParametros(); // tenta novamente
  }

  p.key_bits = input.substring(0, primeiroEspaco).toInt();
  p.k_bits = input.substring(primeiroEspaco + 1, segundoEspaco).toInt();
  p.rng_mode = input.substring(segundoEspaco + 1).toInt();

  Serial.println("\nParâmetros recebidos:");
  Serial.print("Key bits: "); Serial.println(p.key_bits);
  Serial.print("k bits:   "); Serial.println(p.k_bits);
  Serial.print("RNG mode: "); 
  if (p.rng_mode == 0) Serial.println("PRNG");
  else Serial.println("TRNG");

  return p;
}

int paillier_random(mbedtls_mpi *r, const mbedtls_mpi *n) {
  uint8_t buf[256];  // até 2048 bits
  for (size_t i = 0; i < sizeof(buf); i += 4) {
    uint32_t rnd = esp_random();
    memcpy(buf + i, &rnd, 4);
  }
  mbedtls_mpi_read_binary(r, buf, mbedtls_mpi_size(n));
  mbedtls_mpi_mod_mpi(r, r, n);
  return 0;
}

// --- Função L(u) = (u - 1) / n ---
int L_function(mbedtls_mpi *out, const mbedtls_mpi *u, const mbedtls_mpi *n) {
  int ret = 0;
  mbedtls_mpi tmp;
  mbedtls_mpi_init(&tmp);
  MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&tmp, u, 1));
  MBEDTLS_MPI_CHK(mbedtls_mpi_div_mpi(out, NULL, &tmp, n));
cleanup:
  mbedtls_mpi_free(&tmp);
  return ret;
}

// --- Geração de chaves Paillier ---
int paillier_keygen(paillier_key *key, unsigned int bits, mbedtls_ctr_drbg_context *ctr_drbg) {
  int ret = 0;
  mbedtls_mpi p, q, p1, q1, gcdtmp, prod, glambda, Lval;
  mbedtls_mpi_init(&p); mbedtls_mpi_init(&q);
  mbedtls_mpi_init(&p1); mbedtls_mpi_init(&q1);
  mbedtls_mpi_init(&gcdtmp); mbedtls_mpi_init(&prod);
  mbedtls_mpi_init(&glambda); mbedtls_mpi_init(&Lval);
  mbedtls_mpi_init(&key->n); mbedtls_mpi_init(&key->nsq);
  mbedtls_mpi_init(&key->g); mbedtls_mpi_init(&key->lambda); mbedtls_mpi_init(&key->mu);

  size_t half = bits / 2;

  MBEDTLS_MPI_CHK(mbedtls_mpi_gen_prime(&p, half, 0, mbedtls_ctr_drbg_random, ctr_drbg));
  MBEDTLS_MPI_CHK(mbedtls_mpi_gen_prime(&q, half, 0, mbedtls_ctr_drbg_random, ctr_drbg));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&key->n, &p, &q));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&key->nsq, &key->n, &key->n));
  MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&key->g, &key->n, 1));

  MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&p1, &p, 1));
  MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&q1, &q, 1));
  MBEDTLS_MPI_CHK(mbedtls_mpi_gcd(&gcdtmp, &p1, &q1));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&prod, &p1, &q1));
  MBEDTLS_MPI_CHK(mbedtls_mpi_div_mpi(&key->lambda, NULL, &prod, &gcdtmp));

  MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&glambda, &key->g, &key->lambda, &key->nsq, NULL));
  MBEDTLS_MPI_CHK(L_function(&Lval, &glambda, &key->n));
  MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&key->mu, &Lval, &key->n));

cleanup:
  mbedtls_mpi_free(&p); mbedtls_mpi_free(&q); mbedtls_mpi_free(&p1);
  mbedtls_mpi_free(&q1); mbedtls_mpi_free(&gcdtmp); mbedtls_mpi_free(&prod);
  mbedtls_mpi_free(&glambda); mbedtls_mpi_free(&Lval);
  return ret;
}

// --- Encriptação ---
int paillier_encrypt(mbedtls_mpi *c, const mbedtls_mpi *m, const paillier_key *key, mbedtls_ctr_drbg_context *ctr_drbg) {
  int ret = 0;
  mbedtls_mpi r, gm, rn, gcdtmp;
  mbedtls_mpi_init(&r); mbedtls_mpi_init(&gm);
  mbedtls_mpi_init(&rn); mbedtls_mpi_init(&gcdtmp);

  do {
    //MBEDTLS_MPI_CHK(mbedtls_mpi_fill_random(&r, mbedtls_mpi_size(&key->n), mbedtls_ctr_drbg_random, ctr_drbg)); //RNG determinístico
    MBEDTLS_MPI_CHK(paillier_random(&r, &key->n)); //TRNG (ruído do microcontrolador)
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&r, &r, &key->n));
    MBEDTLS_MPI_CHK(mbedtls_mpi_gcd(&gcdtmp, &r, &key->n));
  } while (mbedtls_mpi_cmp_int(&r, 0) == 0 || mbedtls_mpi_cmp_int(&gcdtmp, 1) != 0);

  MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&gm, &key->g, m, &key->nsq, NULL));
  MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&rn, &r, &key->n, &key->nsq, NULL));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(c, &gm, &rn));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(c, c, &key->nsq));

cleanup:
  mbedtls_mpi_free(&r); mbedtls_mpi_free(&gm);
  mbedtls_mpi_free(&rn); mbedtls_mpi_free(&gcdtmp);
  return ret;
}

// --- Decriptação ---
int paillier_decrypt(mbedtls_mpi *m, const mbedtls_mpi *c, const paillier_key *key) {
  int ret = 0;
  mbedtls_mpi u, Lval, tmp;
  mbedtls_mpi_init(&u); mbedtls_mpi_init(&Lval); mbedtls_mpi_init(&tmp);
  MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&u, c, &key->lambda, &key->nsq, NULL));
  MBEDTLS_MPI_CHK(L_function(&Lval, &u, &key->n));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&tmp, &Lval, &key->mu));
  MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(m, &tmp, &key->n));
cleanup:
  mbedtls_mpi_free(&u); mbedtls_mpi_free(&Lval); mbedtls_mpi_free(&tmp);
  return ret;
}

// --- Soma e multiplicação homomórficas ---
void paillier_add(mbedtls_mpi *out, const mbedtls_mpi *c1, const mbedtls_mpi *c2, const paillier_key *key) {
  mbedtls_mpi_mul_mpi(out, c1, c2);
  mbedtls_mpi_mod_mpi(out, out, &key->nsq);
}

void paillier_scalar_mul(mbedtls_mpi *out, const mbedtls_mpi *c, const mbedtls_mpi *k, const paillier_key *key) {
  int ret = 0;
  mbedtls_mpi K;
  mbedtls_mpi_init(&K);

  // Copia o valor de k para K (não apenas o ponteiro)
  MBEDTLS_MPI_CHK( mbedtls_mpi_copy(&K, k) );

  // out = c^k mod n^2
  MBEDTLS_MPI_CHK( mbedtls_mpi_exp_mod(out, c, &K, &key->nsq, NULL) );

cleanup:
  mbedtls_mpi_free(&K);
}

void paillier_algo(int key_bits, int k_bits, int rng) {
  int ret = 0;

  // --- Contextos mbedTLS ---
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr_drbg;
  const char *pers = "paillier_timing";
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr_drbg);

  // --- Variáveis movidas para o topo (antes de qualquer goto) ---
  size_t key_bytes = 0, k_bytes = 0;
  uint32_t heap_start = 0, heap_end = 0;
  unsigned long start_us = 0, end_us = 0;
  uint32_t start_cycles = 0, end_cycles = 0;
  unsigned long elapsed_us = 0;
  double elapsed_ms = 0.0;
  uint32_t elapsed_cycles = 0, mem_used = 0;

  uint8_t *buf1 = NULL, *buf2 = NULL, *bufk = NULL;

  // --- Inicializa chaves e variáveis ---
  paillier_key key;
  mbedtls_mpi m1, m2, c1, c2, csum, msum, cscalar, mscalar, k;
  mbedtls_mpi_init(&m1); mbedtls_mpi_init(&m2);
  mbedtls_mpi_init(&c1); mbedtls_mpi_init(&c2);
  mbedtls_mpi_init(&csum); mbedtls_mpi_init(&msum);
  mbedtls_mpi_init(&cscalar); mbedtls_mpi_init(&mscalar);
  mbedtls_mpi_init(&k);

  // --- Seleção da fonte de entropia ---
  if (rng == 0) {
    Serial.println("[RNG] Usando PRNG (mbedtls_ctr_drbg_random)");
    if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                              (const unsigned char*)pers, strlen(pers)) != 0) {
      Serial.println("Erro ao inicializar PRNG!");
      goto cleanup_all;
    }
  } else if (rng == 1) {
    Serial.println("[RNG] Usando TRNG (seed via esp_random)");
    unsigned char seed_buf[64];
    for (size_t i = 0; i < sizeof(seed_buf); i += 4) {
      uint32_t rnd = esp_random();
      memcpy(seed_buf + i, &rnd, 4);
    }
    if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                              seed_buf, sizeof(seed_buf)) != 0) {
      Serial.println("Erro ao inicializar TRNG!");
      goto cleanup_all;
    }
  } else {
    Serial.println("Parâmetro 'rng' inválido (use 0 = PRNG, 1 = TRNG)");
    goto cleanup_all;
  }

  // --- Calcula tamanhos ---
  key_bytes = (key_bits + 7) / 8;
  k_bytes   = (k_bits   + 7) / 8;

  heap_start = ESP.getFreeHeap();
  start_us = micros();
  start_cycles = ESP.getCycleCount();

  // --- Geração de chave ---
  Serial.printf("Heap antes keygen: %u bytes\n", ESP.getFreeHeap());
  if (paillier_keygen(&key, key_bits, &ctr_drbg) != 0) {
    Serial.println("Erro gerando chave Paillier!");
    goto cleanup_all;
  }
  Serial.printf("Heap depois keygen: %u bytes\n", ESP.getFreeHeap());

  // --- Alocação de buffers ---
  buf1 = (uint8_t*) malloc(key_bytes);
  buf2 = (uint8_t*) malloc(key_bytes);
  bufk = (uint8_t*) malloc(k_bytes);
  if (!buf1 || !buf2 || !bufk) {
    Serial.println("Erro malloc");
    goto cleanup_all;
  }

  // --- Geração de números aleatórios ---
  if (rng == 1) {
    for (size_t i = 0; i < key_bytes; i += 4) {
      uint32_t r = esp_random();
      size_t cpy = min((size_t)4, key_bytes - i);
      memcpy(buf1 + i, &r, cpy);
      r = esp_random();
      memcpy(buf2 + i, &r, cpy);
    }
    for (size_t i = 0; i < k_bytes; i += 4) {
      uint32_t r = esp_random();
      size_t cpy = min((size_t)4, k_bytes - i);
      memcpy(bufk + i, &r, cpy);
    }
    mbedtls_mpi_read_binary(&m1, buf1, key_bytes);
    mbedtls_mpi_read_binary(&m2, buf2, key_bytes);
    mbedtls_mpi_read_binary(&k, bufk, k_bytes);
  } else {
    mbedtls_mpi_fill_random(&m1, key_bytes, mbedtls_ctr_drbg_random, &ctr_drbg);
    mbedtls_mpi_fill_random(&m2, key_bytes, mbedtls_ctr_drbg_random, &ctr_drbg);
    mbedtls_mpi_fill_random(&k,  k_bytes,   mbedtls_ctr_drbg_random, &ctr_drbg);
  }

  mbedtls_mpi_mod_mpi(&m1, &m1, &key.n);
  mbedtls_mpi_mod_mpi(&m2, &m2, &key.n);

  // --- Operações Paillier ---
  paillier_encrypt(&c1, &m1, &key, &ctr_drbg);
  paillier_encrypt(&c2, &m2, &key, &ctr_drbg);
  paillier_add(&csum, &c1, &c2, &key);
  paillier_decrypt(&msum, &csum, &key);
  paillier_scalar_mul(&cscalar, &c1, &k, &key);
  paillier_decrypt(&mscalar, &cscalar, &key);

  // --- Final da medição ---
  end_us = micros();
  end_cycles = ESP.getCycleCount();
  heap_end = ESP.getFreeHeap();

  elapsed_us = end_us - start_us;
  elapsed_ms = (double)elapsed_us / 1e3;
  elapsed_cycles = end_cycles - start_cycles;
  mem_used = (heap_start > heap_end) ? (heap_start - heap_end) : 0;

  Serial.println("\n--- RESULTADOS ---");
  Serial.printf("Tempo total: %.6f s\n", elapsed_ms);
  Serial.printf("Ciclos de CPU: %u\n", elapsed_cycles);
  Serial.printf("Memória usada: %u bytes\n", mem_used);
  Serial.println("------------------");

cleanup_all:
  if (buf1) free(buf1);
  if (buf2) free(buf2);
  if (bufk) free(bufk);

  mbedtls_mpi_free(&m1); mbedtls_mpi_free(&m2);
  mbedtls_mpi_free(&c1); mbedtls_mpi_free(&c2);
  mbedtls_mpi_free(&csum); mbedtls_mpi_free(&msum);
  mbedtls_mpi_free(&cscalar); mbedtls_mpi_free(&mscalar);
  mbedtls_mpi_free(&k);
  mbedtls_mpi_free(&key.n); mbedtls_mpi_free(&key.nsq);
  mbedtls_mpi_free(&key.g); mbedtls_mpi_free(&key.lambda); mbedtls_mpi_free(&key.mu);

  mbedtls_ctr_drbg_free(&ctr_drbg);
  mbedtls_entropy_free(&entropy);
}


// --- Setup ---
void setup() {
  Serial.begin(115200);                  
  delay(500);
  
}

void loop() {
  Parametros parametros = lerParametros();
  paillier_algo(parametros.key_bits, parametros.k_bits, parametros.rng_mode);
}
