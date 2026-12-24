// The C interface of the cState core. The Rust side is src/ffi.rs.
// Every text that a function returns is freed with cs_core_free. A text in a callback is valid only until the callback returns.
#pragma once
#include <stdint.h>

typedef void (*cs_core_ask)(uint64_t number, const char *_Nonnull question);
typedef void (*cs_core_done)(void *_Nullable context, const char *_Nonnull answer);

void cs_core_free(char *_Nullable text);
char *_Nonnull cs_core_new_key(void);
char *_Nonnull cs_core_new_secret(void);
void cs_core_start(const char *_Nonnull key, const char *_Nonnull options, cs_core_ask _Nullable ask, void *_Nullable context, cs_core_done _Nonnull done);
void cs_core_respond(uint64_t number, uint16_t status, const char *_Nonnull body);
void cs_core_request(const char *_Nonnull request, void *_Nullable context, cs_core_done _Nonnull done);
char *_Nullable cs_core_read_ticket(const char *_Nonnull code);
char *_Nullable cs_core_ticket(const char *_Nonnull secret);
void cs_core_network_changed(void);
char *_Nonnull cs_core_merge(const char *_Nonnull stored, const char *_Nonnull incoming);
