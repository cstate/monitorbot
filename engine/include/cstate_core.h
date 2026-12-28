// The C interface of the cState core. The Rust side is src/ffi.rs.
// Every text that a function returns is freed with cs_core_free. A text in a callback is valid only until the callback returns.
#pragma once
#include <stddef.h>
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

// Live channels: terminal, screen and local sites. ../../docs/live.md has the frames.
/// Gets each frame of a channel, in order and from a thread of the library. The bytes are valid only until it returns.
/// Kind 0 is the last call for this context: the channel ended. Its bytes are {"code":"…","error":"…"}, or nothing after cs_live_close.
typedef void (*cs_live_frame)(void *_Nullable context, uint8_t kind, const uint8_t *_Nullable bytes, size_t length);
/// `request` is {"to":"<device id>","at":["ip:port"],"hello":{…}}. The answer is the number of the channel.
uint64_t cs_live_open(const char *_Nonnull request, void *_Nullable context, cs_live_frame _Nonnull frame);
/// Sends one frame. It returns at once.
void cs_live_send(uint64_t channel, uint8_t kind, const uint8_t *_Nullable bytes, size_t length);
void cs_live_close(uint64_t channel);
/// Listens on 127.0.0.1 of this device and passes each connection to the same port of the other device.
/// `request` is {"to":"<device id>","at":[],"port":3000}. The answer is {"port":3000} or {"code":"…","error":"…"}.
/// Prove the level `ports` first, with a channel of the kind `prove`.
void cs_live_forward(const char *_Nonnull request, void *_Nullable context, cs_core_done _Nonnull done);
void cs_live_forward_stop(uint16_t port);
/// How the live connection to a device goes now: "direct", "relay" or null.
char *_Nullable cs_live_path(const char *_Nonnull device);
