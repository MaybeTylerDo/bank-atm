#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>

#define AUTH_KEY_HEX_LEN 64
#define AUTH_KEY_LEN 32
#define AUTH_MAC_HEX_LEN 64

int auth_load_key(const char *path, unsigned char key[AUTH_KEY_LEN]);
int auth_make_mac(const unsigned char key[AUTH_KEY_LEN], const char *msg, char mac[AUTH_MAC_HEX_LEN + 1]);
int auth_check_mac(const unsigned char key[AUTH_KEY_LEN], const char *msg, const char *mac);
int auth_make_packet(const unsigned char key[AUTH_KEY_LEN], const char *body, char *packet, size_t packet_len);
int auth_check_packet(const unsigned char key[AUTH_KEY_LEN], char *packet, char *body, size_t body_len);

#endif