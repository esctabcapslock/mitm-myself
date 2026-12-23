#include <stddef.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdbool.h>
#include <pcap/pcap.h>
typedef struct Engine Engine;
Engine *engine_new(void);
void engine_free(Engine *);
bool engine_config(Engine *, const uint8_t *, size_t, bool);
bool engine_listed(const Engine *, const char *);
int32_t engine_hits(const Engine *, const uint8_t *, size_t);
typedef struct Vault Vault;
Vault *vault_open(const char *, const uint8_t key[32]);
void vault_free(Vault *);
void vault_record_panics(const char *path);
char *vault_command(Vault *, const char *, const uint8_t *, size_t);
void vault_release(char *);
typedef struct HttpsExchange HttpsExchange;
HttpsExchange *vault_prepare_https(Vault *, const char *app, const char *host, uint16_t port, const char *process);
/* host is the name the app connected to; under ECH, the decrypted inner name. */
typedef void (*VaultRequestSeen)(void *context, const char *ip, const char *host, int64_t hits, const char *body);
bool vault_relay_https(HttpsExchange *, int client, int origin, const char *ca_bundle, VaultRequestSeen seen, void *context);
int64_t vault_record_early(Vault *, const char *app, const char *host, const char *ip, int64_t hits, const char *body, const char *process);
bool vault_relay_http3(HttpsExchange *, int client, int cancellation, uint16_t bridge_port, const char *ip, const char *ca_bundle);
bool vault_save_https(Vault *, HttpsExchange *, int64_t early_id);
void vault_free_https(HttpsExchange *);
typedef struct QuicClientHello QuicClientHello;
QuicClientHello *quic_initial_new(void);
ssize_t quic_initial_push(QuicClientHello *, const uint8_t *, size_t, uint8_t *, size_t);
void quic_initial_free(QuicClientHello *);
typedef struct Netstack Netstack;
typedef struct {
    uint64_t id;
    uint8_t version;
    uint8_t source_ip[16];
    uint16_t source_port;
    uint8_t destination_ip[16];
    uint16_t destination_port;
} NetFlow;
typedef struct {
    uint8_t version;
    uint8_t source_ip[16];
    uint8_t destination_ip[16];
    uint16_t source_port;
    uint16_t destination_port;
    size_t payload_offset;
    size_t payload_length;
} NetDatagram;
bool netdatagram_parse(const uint8_t *, size_t, NetDatagram *);
size_t netdatagram_emit(const NetDatagram *, const uint8_t *, size_t, uint8_t *, size_t);
Netstack *netstack_new(const uint8_t gateway[4], const uint8_t *gateway6, int64_t now_ms);
void netstack_free(Netstack *);
void netstack_push(Netstack *, const uint8_t *, size_t);
void netstack_poll(Netstack *, int64_t now_ms);
ssize_t netstack_outbound(Netstack *, uint8_t *, size_t);
bool netstack_accept(Netstack *, NetFlow *);
ssize_t netstack_recv(Netstack *, uint64_t flow, uint8_t *, size_t);
ssize_t netstack_send(Netstack *, uint64_t flow, const uint8_t *, size_t);
void netstack_close(Netstack *, uint64_t flow);
void netstack_abort(Netstack *, uint64_t flow);
uint32_t netstack_status(Netstack *, uint64_t flow);
bool netstack_release(Netstack *, uint64_t flow);
#ifdef __APPLE__
bool vault_derive_key(const uint8_t *password, size_t length, const uint8_t salt[16], uint8_t output[32]);
bool macos_vault_legacy_key(const char *service, uint8_t output[32]);
#endif
