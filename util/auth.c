#include "auth.h"
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int auth_load_key(const char *path, unsigned char key[AUTH_KEY_LEN])
{
    FILE *fp = fopen(path, "r");
    char hex[AUTH_KEY_HEX_LEN + 8];
    int hi, lo;
    int i;

    if (fp == NULL) return 0;
    if (fgets(hex, sizeof(hex), fp) == NULL) {
        fclose(fp);
        return 0;
    }
    fclose(fp);

    hex[strcspn(hex, "\r\n")] = '\0';
    if (strlen(hex) != AUTH_KEY_HEX_LEN) return 0;

    for (i = 0; i < AUTH_KEY_LEN; i++) {
        hi = hex_value(hex[i * 2]);
        lo = hex_value(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        key[i] = (unsigned char)((hi << 4) | lo);
    }

    return 1;
}

int auth_make_mac(const unsigned char key[AUTH_KEY_LEN], const char *msg, char mac[AUTH_MAC_HEX_LEN + 1])
{
    unsigned char raw[EVP_MAX_MD_SIZE];
    unsigned int raw_len = 0;
    unsigned int i;

    if (HMAC(EVP_sha256(), key, AUTH_KEY_LEN, (const unsigned char *)msg, strlen(msg), raw, &raw_len) == NULL) {
        return 0;
    }

    if (raw_len != 32) return 0;

    for (i = 0; i < raw_len; i++) {
        sprintf(mac + i * 2, "%02x", raw[i]);
    }
    mac[AUTH_MAC_HEX_LEN] = '\0';

    return 1;
}

int auth_check_mac(const unsigned char key[AUTH_KEY_LEN], const char *msg, const char *mac)
{
    char expected[AUTH_MAC_HEX_LEN + 1];
    unsigned char diff = 0;
    int i;

    if (mac == NULL || strlen(mac) != AUTH_MAC_HEX_LEN) return 0;

    for (i = 0; i < AUTH_MAC_HEX_LEN; i++) {
        if (!isxdigit((unsigned char)mac[i])) return 0;
    }

    if (!auth_make_mac(key, msg, expected)) return 0;

    for (i = 0; i < AUTH_MAC_HEX_LEN; i++) {
        diff |= (unsigned char)expected[i] ^ (unsigned char)mac[i];
    }

    return diff == 0;
}

int auth_make_packet(const unsigned char key[AUTH_KEY_LEN], const char *body, char *packet, size_t packet_len)
{
    char mac[AUTH_MAC_HEX_LEN + 1];
    int n;

    if (!auth_make_mac(key, body, mac)) return 0;

    n = snprintf(packet, packet_len, "%s %s", body, mac);
    return n >= 0 && (size_t)n < packet_len;
}

int auth_check_packet(const unsigned char key[AUTH_KEY_LEN], char *packet, char *body, size_t body_len)
{
    char *mac;
    int n;

    mac = strrchr(packet, ' ');
    if (mac == NULL) return 0;

    *mac = '\0';
    mac++;

    if (!auth_check_mac(key, packet, mac)) return 0;

    n = snprintf(body, body_len, "%s", packet);
    return n >= 0 && (size_t)n < body_len;
}