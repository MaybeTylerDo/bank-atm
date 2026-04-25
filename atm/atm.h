/*
 * The ATM interfaces with the user.  User commands should be
 * handled by atm_process_command.
 *
 * The ATM can read .card files and the .atm init file, but not any
 * other files you want to create.
 *
 * Feel free to update the struct and the processing as you desire
 * (though you probably won't need/want to change send/recv).
 */

#ifndef __ATM_H__
#define __ATM_H__

#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdio.h>
#include <time.h> // Added by Vetri
#include "auth.h"
#include <stdbool.h> // Tyler added this

typedef struct _ATM
{
    // Networking state
    int sockfd;
    struct sockaddr_in rtr_addr;
    struct sockaddr_in atm_addr;

    // Protocol state
    // TODO add more, as needed
    bool logged_in; // Whether the ATM is in use 
    // bool authorized_session;    // Whether the ATM has authorized access for specific user
    char user[251];    // name of the user
    // Maybe have an id code?
    unsigned int session_id; //vetri
    unsigned int command_counter;
    int session_command_count;
    int failed_pin_attempts;
    time_t lockout_until;
    unsigned char auth_key[AUTH_KEY_LEN];
} ATM;

ATM* atm_create();
void atm_free(ATM *atm);
ssize_t atm_send(ATM *atm, char *data, size_t data_len);
ssize_t atm_recv(ATM *atm, char *data, size_t max_data_len);
void atm_process_command(ATM *atm, char *command);
void atm_print_prompt(ATM *atm);
int atm_load_init_file(const char *path);
int valid_user(char *user);

#endif
