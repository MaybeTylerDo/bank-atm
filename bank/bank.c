#include "bank.h"
#include "ports.h"
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <limits.h>
#include <ctype.h>

#define MAX_WITHDRAW_PER_TXN 500
static unsigned char loaded_auth_key[AUTH_KEY_LEN];

static void audit_log(const char *event, const char *detail)
{
    FILE *fp = fopen("security.log", "a");
    if (fp == NULL) {
        return;
    }
    fprintf(fp, "[BANK] %s: %s\n", event, detail);
    fclose(fp);
}

static void bank_send_auth(Bank *bank, const char *body)
{
    char packet[512];

    if (auth_make_packet(bank->auth_key, body, packet, sizeof(packet))) {
        bank_send(bank, packet, strlen(packet));
    }
}

static int is_valid_username(const char *user)
{
    size_t len = strlen(user);
    size_t i;
    if (len == 0 || len > 250) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (!isalpha((unsigned char) user[i])) {
            return 0;
        }
    }
    return 1;
}

static int is_valid_pin(const char *pin)
{
    int i;
    if (strlen(pin) != 4) {
        return 0;
    }
    for (i = 0; i < 4; i++) {
        if (!isdigit((unsigned char) pin[i])) {
            return 0;
        }
    }
    return 1;
}

static int parse_nonnegative_int(const char *s, int *out)
{
    long value;
    char *end;
    size_t i;

    if (s == NULL || s[0] == '\0') {
        return 0;
    }

    for (i = 0; s[i] != '\0' && s[i] != '\n'; i++) {
        if (!isdigit((unsigned char) s[i])) {
            return 0;
        }
    }

    value = strtol(s, &end, 10);

    if ((*end != '\0' && *end != '\n') || value < 0 || value > INT_MAX) {
        return 0;
    }

    *out = (int) value;
    return 1;
}

static int parse_uint_token(const char *s, unsigned int *out)
{
    unsigned long value;
    char *end;
    size_t i;

    if (s == NULL || s[0] == '\0') {
        return 0;
    }

    for (i = 0; s[i] != '\0' && s[i] != '\n'; i++) {
        if (!isdigit((unsigned char) s[i])) {
            return 0;
        }
    }

    value = strtoul(s, &end, 10);

    if ((*end != '\0' && *end != '\n') || value > UINT_MAX) {
        return 0;
    }

    *out = (unsigned int) value;
    return 1;
}

static int find_user_index(Bank *bank, const char *name)
{
    int i;
    for (i = 0; i < bank->user_count; i++) {
        if (bank->users[i].in_use && strcmp(bank->users[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static int check_replay(BankUser *user, unsigned int session_id, unsigned int counter)
{
    if (session_id == 0 || counter == 0) {
        return 0;
    }

    if (user->last_session_id == session_id && counter <= user->last_command_counter) {
        return 0;
    }

    if (user->last_session_id != session_id) {
        user->last_session_id = session_id;
        user->last_command_counter = 0;
    }

    user->last_command_counter = counter;
    return 1;
}

Bank* bank_create()
{
    Bank *bank = (Bank*) malloc(sizeof(Bank));
    if(bank == NULL)
    {
        perror("Could not allocate Bank");
        exit(1);
    }

    // Set up the network state
    bank->sockfd=socket(AF_INET,SOCK_DGRAM,0);

    bzero(&bank->rtr_addr,sizeof(bank->rtr_addr));
    bank->rtr_addr.sin_family = AF_INET;
    bank->rtr_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    bank->rtr_addr.sin_port=htons(ROUTER_PORT);

    bzero(&bank->bank_addr, sizeof(bank->bank_addr));
    bank->bank_addr.sin_family = AF_INET;
    bank->bank_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    bank->bank_addr.sin_port = htons(BANK_PORT);
    bind(bank->sockfd,(struct sockaddr *)&bank->bank_addr,sizeof(bank->bank_addr));

    // Set up the protocol state
    // TODO set up more, as needed
    bank->user_count = 0;
    memset(bank->users, 0, sizeof(bank->users));
    memcpy(bank->auth_key, loaded_auth_key, AUTH_KEY_LEN);

    return bank;
}

void bank_free(Bank *bank)
{
    if(bank != NULL)
    {
        close(bank->sockfd);
        free(bank);
    }
}

ssize_t bank_send(Bank *bank, char *data, size_t data_len)
{
    // Returns the number of bytes sent; negative on error
    return sendto(bank->sockfd, data, data_len, 0,
                  (struct sockaddr*) &bank->rtr_addr, sizeof(bank->rtr_addr));
}

ssize_t bank_recv(Bank *bank, char *data, size_t max_data_len)
{
    // Returns the number of bytes received; negative on error
    return recvfrom(bank->sockfd, data, max_data_len, 0, NULL, NULL);
}

int bank_load_init_file(const char *path)
{
    return auth_load_key(path, loaded_auth_key);
}

void bank_process_local_command(Bank *bank, char *command, size_t len)
{
    char cmd[32];
    (void) len;

    if (sscanf(command, "%31s", cmd) != 1) {
        printf("Invalid command\n");
        return;
    }

    if (strcmp(cmd, "create-user") == 0) {
        char user[251], pin[6], balance_s[64], extra[64];
        // pin[6] so it can accept any extra char and if it has 5 characters, then it wont be validated
        int balance;
        int idx;
        char filename[256];
        FILE *card;

        if (sscanf(command, "%*s %250s %5s %63s %63s", user, pin, balance_s, extra) != 3 ||
            !is_valid_username(user) || !is_valid_pin(pin) || !parse_nonnegative_int(balance_s, &balance)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }

        if (find_user_index(bank, user) >= 0) {
            printf("Error:  user %s already exists\n", user);
            return;
        }

        if (bank->user_count >= BANK_MAX_USERS) {
            printf("Error creating card file for user %s\n", user);
            return;
        }

        idx = bank->user_count;

        memset(&bank->users[idx], 0, sizeof(BankUser));

        bank->users[idx].in_use = true;
        strcpy(bank->users[idx].name, user);
        strcpy(bank->users[idx].pin, pin);
        bank->users[idx].balance = balance;

        snprintf(filename, sizeof(filename), "%s.card", user);
        card = fopen(filename, "w");
        if (card == NULL) {
            memset(&bank->users[idx], 0, sizeof(BankUser));
            printf("Error creating card file for user %s\n", user);
            return;
        }

        /* Minimal placeholder card data; protocol-specific contents can change later. */
        fprintf(card, "%s\n", user);
	fprintf(card, "%s\n", pin);
	fprintf(card, "%s\n", balance_s);
        fclose(card);

        bank->user_count++;
        printf("Created user %s\n", user);
        return;
    }

    if (strcmp(cmd, "deposit") == 0) {
        char user[251], amt_s[64], extra[64];
        int amt;
        int idx;

        if (sscanf(command, "%*s %250s %63s %63s", user, amt_s, extra) != 2 ||
            !is_valid_username(user) || !parse_nonnegative_int(amt_s, &amt)) {
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }

        idx = find_user_index(bank, user);
        if (idx < 0) {
            printf("No such user\n");
            return;
        }

        if (bank->users[idx].balance > INT_MAX - amt) {
            printf("Too rich for this program\n");
            return;
        }

        bank->users[idx].balance += amt;
        printf("$%d added to %s's account\n", amt, user);
        return;
    }

    if (strcmp(cmd, "balance") == 0) {
        char user[251], extra[64];
        int idx;

        if (sscanf(command, "%*s %250s %63s", user, extra) != 1 || !is_valid_username(user)) {
            printf("Usage:  balance <user-name>\n");
            return;
        }

        idx = find_user_index(bank, user);
        if (idx < 0) {
            printf("No such user\n");
            return;
        }

        printf("$%d\n", bank->users[idx].balance);
        return;
    }

    printf("Invalid command\n");
}

void bank_process_remote_command(Bank *bank, char *command, size_t len)
{
    char body[1000];
    char cmd[64], user[251], amt_s[64], session_s[64], counter_s[64], extra[64];
    char response[256];
    unsigned int session_id;
    unsigned int counter;
    int idx;
    int amt;

    if (len >= 1000) {
        return;
    }

    command[len] = '\0';

    if (!auth_check_packet(bank->auth_key, command, body, sizeof(body))) {
        audit_log("bad-atm-mac", "remote-command");
        bank_send_auth(bank, "Invalid request");
        return;
    }

    if (sscanf(body, "%63s", cmd) != 1) {
        bank_send_auth(bank, "Invalid request");
        return;
    }

    if (strcmp(cmd, "balance") == 0) {
        if (sscanf(body, "%*s %250s %63s %63s %63s", user, session_s, counter_s, extra) != 3 ||
            !is_valid_username(user) ||
            !parse_uint_token(session_s, &session_id) ||
            !parse_uint_token(counter_s, &counter)) {
            audit_log("malformed-remote", "balance");
            bank_send_auth(bank, "Invalid request");
            return;
        }

        idx = find_user_index(bank, user);

        if (idx < 0) {
            snprintf(response, sizeof(response), "Invalid request");
            audit_log("remote-invalid-user", user);
        } else if (!check_replay(&bank->users[idx], session_id, counter)) {
            snprintf(response, sizeof(response), "Invalid request");
            audit_log("replay-blocked", user);
        } else {
            snprintf(response, sizeof(response), "$%d", bank->users[idx].balance);
        }

        bank_send_auth(bank, response);
        return;
    }

    if (strcmp(cmd, "withdraw") == 0) {
        if (sscanf(body, "%*s %250s %63s %63s %63s %63s", user, amt_s, session_s, counter_s, extra) != 4 ||
            !is_valid_username(user) ||
            !parse_nonnegative_int(amt_s, &amt) ||
            !parse_uint_token(session_s, &session_id) ||
            !parse_uint_token(counter_s, &counter)) {
            audit_log("malformed-remote", "withdraw");
            bank_send_auth(bank, "Invalid request");
            return;
        }

        idx = find_user_index(bank, user);

        if (idx < 0) {
            snprintf(response, sizeof(response), "Invalid request");
            audit_log("remote-invalid-user", user);
        } else if (!check_replay(&bank->users[idx], session_id, counter)) {
            snprintf(response, sizeof(response), "Invalid request");
            audit_log("replay-blocked", user);
        } else if (false && amt > MAX_WITHDRAW_PER_TXN) {
            snprintf(response, sizeof(response), "Withdrawal amount exceeds transaction limit");
            audit_log("transaction-limit", user);
        } else if (bank->users[idx].balance < amt) {
            snprintf(response, sizeof(response), "Insufficient funds");
            audit_log("insufficient-funds", user);
        } else {
            bank->users[idx].balance -= amt;
            snprintf(response, sizeof(response), "$%d dispensed", amt);
            audit_log("withdraw", user);
        }

        bank_send_auth(bank, response);
        return;
    }

    if (strcmp(cmd, "pincheck") == 0) {
	char pin[6];
        if (sscanf(command, "%*s %250s %6s %63s", user, pin, extra) != 2) {
	    /* To get to this point, the atm has to already have validated the input, as it is not user generated, so this part shouldn't be necessary */
	    printf("Something has gone very wrong");
	    return;
	}

	if (strcmp(pin, bank->users[find_user_index(bank, user)].pin) == 0) {
	    snprintf(response, sizeof(response), "1");
	} else {
	    snprintf(response, sizeof(response), "0");
	}
	bank_send(bank, response, strlen(response));
	return;
    }

    audit_log("invalid-remote-command", cmd);
    bank_send_auth(bank, "Invalid request");
}

	/*
	 * The following is a toy example that simply receives a
	 * string from the ATM, prepends "Bank got: " and echoes 
	 * it back to the ATM before printing it to stdout.
	 */

	/*	
    char sendline[1000];
    command[len]=0;
    sprintf(sendline, "Bank got: %s", command);
    bank_send(bank, sendline, strlen(sendline));
    printf("Received the following:\n");
    fputs(command, stdout);
	*/
