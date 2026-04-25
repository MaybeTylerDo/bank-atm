#include "atm.h"
#include "ports.h"
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <ctype.h>
#include <limits.h> // vetri
#include "auth.h"

#define MAX_WITHDRAW_PER_TXN 500
#define MAX_SESSION_COMMANDS 5
#define MAX_PIN_ATTEMPTS 5
#define LOCKOUT_SECONDS 300
static unsigned char loaded_auth_key[AUTH_KEY_LEN];

static void audit_log(const char *event, const char *detail)
{
    FILE *fp = fopen("security.log", "a");
    if (fp == NULL) {
        return;
    }
    fprintf(fp, "[ATM] %s: %s\n", event, detail);
    fclose(fp);
}

static void logout(ATM *atm)
{
    atm->logged_in = false;
    atm->user[0] = '\0';
    atm->session_id = 0;
    atm->command_counter = 0;
    atm->session_command_count = 0;
}

static int parse_nonnegative_int_token(const char *s, int *out)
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

static int constant_time_equal_4(const char *a, const char *b)
{
    unsigned char diff = 0;
    int i;
    for (i = 0; i < 4; i++) {
        diff |= (unsigned char) a[i] ^ (unsigned char) b[i];
    }
    return diff == 0;
}

static int valid_pin(const char *pin)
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

static int card_file_valid_for_user(FILE *fptr, const char *user, char *stored_pin, size_t stored_pin_len)
{
    char name[251];
    char balance_s[64];
    int dummy;

    if (!fgets(name, sizeof(name), fptr) || !fgets(stored_pin, stored_pin_len, fptr) || !fgets(balance_s, sizeof(balance_s), fptr)) {
        return 0;
    }

    name[strcspn(name, "\n")] = '\0';
    stored_pin[strcspn(stored_pin, "\n")] = '\0';

    if (strcmp(name, user) != 0 || !valid_pin(stored_pin)) {
        return 0;
    }

    if (!parse_nonnegative_int_token(balance_s, &dummy) && strcmp(balance_s, "0\n") != 0 && strcmp(balance_s, "0") != 0) {
        return 0;
    }

    return 1;
}

static int session_can_run_command(ATM *atm)
{
    if (!atm->logged_in) {
        printf("No user logged in\n");
        return 0;
    }

    if (false && atm->session_command_count >= MAX_SESSION_COMMANDS) {
        audit_log("session-timeout", atm->user);
        logout(atm);
        printf("Session expired\n");
        return 0;
    }

    return 1;
}

ATM* atm_create()
{
    ATM *atm = (ATM*) malloc(sizeof(ATM));
    if(atm == NULL)
    {
        perror("Could not allocate ATM");
        exit(1);
    }

    // Set up the network state
    atm->sockfd=socket(AF_INET,SOCK_DGRAM,0);

    bzero(&atm->rtr_addr,sizeof(atm->rtr_addr));
    atm->rtr_addr.sin_family = AF_INET;
    atm->rtr_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    atm->rtr_addr.sin_port=htons(ROUTER_PORT);

    bzero(&atm->atm_addr, sizeof(atm->atm_addr));
    atm->atm_addr.sin_family = AF_INET;
    atm->atm_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    atm->atm_addr.sin_port = htons(ATM_PORT);
    bind(atm->sockfd,(struct sockaddr *)&atm->atm_addr,sizeof(atm->atm_addr));

    // Set up the protocol state
    // Should reflect additions in the protocol state in atm.h
    // TODO set up more, as needed
    atm->logged_in = false;
   // atm->authorized_session = false;
    
    atm->user[0] = '\0';
    atm->session_id = 0;
    atm->command_counter = 0;
    atm->session_command_count = 0;
    atm->failed_pin_attempts = 0;
    atm->lockout_until = 0;
    memcpy(atm->auth_key, loaded_auth_key, AUTH_KEY_LEN);
    srand((unsigned int) time(NULL) ^ (unsigned int) getpid());

    return atm;
}

void atm_free(ATM *atm)
{
    if(atm != NULL)
    {
        close(atm->sockfd);
        free(atm);
    }
}

ssize_t atm_send(ATM *atm, char *data, size_t data_len)
{
    // Returns the number of bytes sent; negative on error
    return sendto(atm->sockfd, data, data_len, 0,
                  (struct sockaddr*) &atm->rtr_addr, sizeof(atm->rtr_addr));
}

ssize_t atm_recv(ATM *atm, char *data, size_t max_data_len)
{
    // Returns the number of bytes received; negative on error
    return recvfrom(atm->sockfd, data, max_data_len, 0, NULL, NULL);
}

void atm_print_prompt(ATM *atm)
{
    if (atm->logged_in && atm->user[0] != '\0') {
        printf("ATM (%s):  ", atm->user);
        return;
    }
    printf("ATM: ");
}

int atm_load_init_file(const char *path)
{
    return auth_load_key(path, loaded_auth_key);
}

void atm_process_command(ATM *atm, char *command)
{
    // TODO: Implement the ATM's side of the ATM-bank protocol
    //
    char cmd[64];
    if (sscanf(command, "%63s", cmd) != 1){ // Checking if command is empty and avoids buffer overflow
        printf("Invalid command\n");
        return;
    }

    // Begin if statements for commands
    
    if (strcmp(cmd, "begin-session") == 0) {
        char user[251];
        char extra[64];
        char filename[256];
        FILE *fptr;
        char user_input[16];
        char pin[16];
        time_t now = time(NULL);

        if (atm->logged_in) {
            printf("A user is already logged in\n");
            return;
        }

        if (atm->lockout_until > now) {
            audit_log("lockout-active", "begin-session blocked");
            printf("Too many failed attempts. Try again later.\n");
            return;
        }

        if (sscanf(command, "%*s %250s %63s", user, extra) != 1 || !valid_user(user)) {
            printf("Usage: begin-session <user-name>\n");
            audit_log("malformed-command", "begin-session");
            return;
        }

        snprintf(filename, sizeof(filename), "%s.card", user);
        fptr = fopen(filename, "r");

        if (fptr == NULL) {
            if (access(filename, F_OK) == -1) {
                    // user.card does not exist
                    printf("No such user\n");
                } else {
                    // file exists but can't be opened
                    printf("Unable to access %s's card\n", user);
		}
            return;
        }

        printf("PIN? ");

        if (!fgets(user_input, sizeof(user_input), stdin)) {
            fclose(fptr);
            return;
        }

        user_input[strcspn(user_input, "\n")] = '\0';

        if (!valid_pin(user_input) ||
            !card_file_valid_for_user(fptr, user, pin, sizeof(pin)) ||
            !constant_time_equal_4(user_input, pin)) {
            fclose(fptr);

            atm->failed_pin_attempts++;
            audit_log("failed-login", user);

            if (atm->failed_pin_attempts >= MAX_PIN_ATTEMPTS) {
                atm->lockout_until = time(NULL) + LOCKOUT_SECONDS;
                atm->failed_pin_attempts = 0;
                printf("Too many failed attempts. Try again later.\n");
            } else {
                printf("Not authorized\n");
            }

            return;
        } else {
	    char msg[600];
	    char body[512];
	    char reply[1024];
	    char reply_body[1024];
	    int n;

	    snprintf(body, sizeof(body), "pincheck %s %s", user, pin);

	    if (!auth_make_packet(atm->auth_key, body, msg, sizeof(msg))) {
                printf("Invalid request\n");
                return;
            }

	    atm_send(atm, msg, strlen(msg));

	    n = atm_recv(atm, reply, sizeof(reply) - 1);

	    if (n <= 0) {
	        return;
	    }

	    if (!auth_check_packet(atm->auth_key, reply, reply_body, sizeof(reply_body))) {
                printf("Invalid response\n");
                audit_log("bad-bank-mac", atm->user);
                return;
            }

	    if (strcmp("1", reply_body) != 0) {
		fclose(fptr);
		
		atm->failed_pin_attempts++;
                audit_log("failed-login", user);

                if (atm->failed_pin_attempts >= MAX_PIN_ATTEMPTS) {
                    atm->lockout_until = time(NULL) + LOCKOUT_SECONDS;
                    atm->failed_pin_attempts = 0;
                    printf("Too many failed attempts. Try again later.\n");
                } else {
                     printf("Not authorized\n");
                }
	        return;
	    }
	}

        fclose(fptr);

        printf("Authorized\n");

        atm->logged_in = true;
        strncpy(atm->user, user, sizeof(atm->user));
        atm->user[sizeof(atm->user) - 1] = '\0';

        atm->session_id = ((unsigned int) rand() << 16) ^ (unsigned int) rand() ^ (unsigned int) time(NULL);

        if (atm->session_id == 0) {
            atm->session_id = 1;
        }

        atm->command_counter = 0;
        atm->session_command_count = 0;
        atm->failed_pin_attempts = 0;

        audit_log("login-success", user);
        return;
    }
    else if (strcmp(cmd, "withdraw") == 0) {
        char amt_s[64];
        char extra[64];
        int amt;
        char body[512];
        char msg[600];
        char reply[1024];
        char reply_body[1024];
        int n;

        if (!session_can_run_command(atm)) {
            return;
        }

        if (sscanf(command, "%*s %63s %63s", amt_s, extra) != 1 ||
            !parse_nonnegative_int_token(amt_s, &amt)) {
            printf("Usage: withdraw <amt>\n");
            audit_log("malformed-command", "withdraw");
            return;
        }

        if (false && amt > MAX_WITHDRAW_PER_TXN) {
            printf("Withdrawal amount exceeds transaction limit\n");
            audit_log("transaction-limit", atm->user);
            return;
        }

        atm->command_counter++;

        snprintf(body, sizeof(body), "withdraw %s %d %u %u",
                atm->user, amt, atm->session_id, atm->command_counter);

        if (!auth_make_packet(atm->auth_key, body, msg, sizeof(msg))) {
            printf("Invalid request\n");
            return;
        }

        atm_send(atm, msg, strlen(msg));


        n = atm_recv(atm, reply, sizeof(reply) - 1);

        if (n <= 0) {
            return;
        }

        reply[n] = '\0';

        if (!auth_check_packet(atm->auth_key, reply, reply_body, sizeof(reply_body))) {
            printf("Invalid response\n");
            audit_log("bad-bank-mac", atm->user);
            return;
        }

        printf("%s\n", reply_body);

        atm->session_command_count++;
        audit_log("withdraw", atm->user);
    }
    else if (strcmp(cmd, "balance") == 0) {
        char extra[64];
        char body[512];
        char msg[600];
        char reply[1024];
        char reply_body[1024];
        int n;

        if (!session_can_run_command(atm)) {
            return;
        }

        if (sscanf(command, "%*s %63s", extra) == 1) {
            printf("Usage: balance\n");
            audit_log("malformed-command", "balance");
            return;
        }

        atm->command_counter++;

        snprintf(body, sizeof(body), "balance %s %u %u",
                atm->user, atm->session_id, atm->command_counter);

        if (!auth_make_packet(atm->auth_key, body, msg, sizeof(msg))) {
            printf("Invalid request\n");
            return;
        }

        atm_send(atm, msg, strlen(msg));

        n = atm_recv(atm, reply, sizeof(reply) - 1);

        if (n <= 0) {
            return;
        }

        reply[n] = '\0';

        if (!auth_check_packet(atm->auth_key, reply, reply_body, sizeof(reply_body))) {
            printf("Invalid response\n");
            audit_log("bad-bank-mac", atm->user);
            return;
        }

        printf("%s\n", reply_body);

        atm->session_command_count++;
        audit_log("balance", atm->user);
    }
    else if (strcmp(cmd, "end-session") == 0) {
        char extra[64];

        if (sscanf(command, "%*s %63s", extra) == 1) {
            printf("Usage: end-session\n");
            audit_log("malformed-command", "end-session");
            return;
        }

        if (atm->logged_in) {
            audit_log("logout", atm->user);
            logout(atm);
            printf("User logged out\n");
            return;
        }

        printf("No user logged in\n");
    }
    else {
        // Error 
        printf("Invalid command\n");
    }
	/*
	 * The following is a toy example that simply sends the
	 * user's command to the bank, receives a message from the
	 * bank, and then prints it to stdout.
	 */

	/*
    char recvline[10000];
    int n;

    atm_send(atm, command, strlen(command));
    n = atm_recv(atm,recvline,10000);
    recvline[n]=0;
    fputs(recvline,stdout);
	*/
}

/*
*  `<user-name>`: a name that can consist only of upper and lower
          case characters (`[a-zA-Z]+`). (Valid user names are at most 250
          characters.)
*/
int valid_user(char *user) {
    int len = strlen(user);
    if (len == 0 || len > 250){
        return 0;
    }
    for (int i = 0; i < len; i++) {
        if (!((user[i] >= 'a' && user[i] <= 'z') || (user[i] >= 'A' && user[i] <= 'Z'))){
            return false;
        }
    }
    return true;
}
