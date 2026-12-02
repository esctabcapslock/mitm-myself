#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef struct Engine Engine;
Engine *engine_new(void);
void engine_free(Engine *);
bool engine_config(Engine *, const uint8_t *, size_t, bool);
bool engine_listed(const Engine *, const char *);
int32_t engine_hits(const Engine *, const uint8_t *, size_t);
typedef struct Vault Vault;
Vault *vault_open(const char *, const uint8_t key[32]);
void vault_free(Vault *);
char *vault_command(Vault *, const char *, const uint8_t *, size_t);
void vault_release(char *);
#ifdef __APPLE__
Vault *macos_vault_open(const char *base, const char *service);
#endif
