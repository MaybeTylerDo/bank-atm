#include "atm.h"
#include "ports.h"
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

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
    strcpy(atm->prompt, "ATM: ");
    atm->user[0] = '\0';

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

void atm_process_command(ATM *atm, char *command)
{
    // TODO: Implement the ATM's side of the ATM-bank protocol
    // 
    printf(atm->prompt);
    char cmd[64];
    if (sscanf(command, "%63s", cmd) != 1){ // Checking if command is empty and avoids buffer overflow
        printf("Invalid Command\n");
        return;
    }

    // Begin if statements for commands
    
    if (strcmp(cmd, "begin-session") == 0) {
        char user[251];     // user limit of 250 char + 1 for terminator 
        char extra[64];
        // gets user
        // read from user.card (created in bank)
        
        // prompt for PIN
        // If pin is correct, print "Authorized" and allow for other 3 commands

        if (atm->logged_in) {
            printf("A user is already logged in\n");
            return;
        }
        else if (sscanf(command, "%*s %250s %63s", user, extra) != 1) {
            printf("Usage: begin-session <user-name>\n");
            return;
        }
        else {
            // Checks for valid username
            if (!valid_user(user)){    
                printf("Usage: begin-session <user-name>\n");
                return;
            }
            else {
                // Open <user>.card
                char filename[256];
                sprintf(filename, "%s.card", user);
                FILE* fptr;
                fptr = fopen(filename, "r");
                char pin[5];
                if (fptr == NULL) {
                    printf("Unable to access %s's card\n", user);
                    return;
                }
                else {

                }
                // *************************************************
                // GET PIN BASED ON .CARD FILE
                // *************************************************
                fclose(fptr);
                // ************************************************
                // Check to see if user matches a name on the bank
                // printf("No such user\n");
                // *************************************************
                // Prompt for PIN
                char try_pin[5];
                printf("PIN? ");
                scanf("%s", try_pin);
                // send AUTH to bank
                if (strcmp(try_pin, pin) != 0) {
                    printf("Not authorized\n");
                    return;
                }
                else {
                    printf("Authorized\n");
                    // Change prompt from ATM: to ATM (<user>): 
                    atm->logged_in = true;
                    // atm->authorized_session = true;
                    sprintf(atm->prompt, "ATM (%s): ", user);
                    strcpy(atm->user, user);
                }

                
            }    
        }
    }   
    else if (strcmp(cmd, "withdraw") == 0) {
        if (atm->logged_in) {
            int amt;
            char extra[64];
            // parse: withdraw <amt> and ensure no extra args
            if (sscanf(command, "%*s %d %63s", &amt, extra) != 1 || amt < 0) {
                printf("Usage: withdraw <amt>\n");
                return;
            }
            // build msg to bank
            char msg[512]; // amt is not limited to a specific amount of characters, thus we chose an arbitrarily large size
            snprintf(msg, sizeof(msg), "withdrawal %s %d", atm->user, amt);

            //send request to bank
            atm_send(atm, msg, strlen(msg));

            char reply[1024];
            int n = atm_recv(atm, reply, sizeof(reply) - 1);
            if (n <= 0) return;

             // print bank response ("$xxx dispensed" or "Insufficient funds")
            printf("%s\n", reply);

        }
        else {
            printf("No user logged in\n");
        }
    }
    else if (strcmp(cmd, "balance") == 0) {
        if (atm->logged_in) {
            // check for extra arguments
            char extra[64];
            if (sscanf(command, "%*s %63s", extra) == 1) {
                printf("Usage: balance\n");
                return;
            }
            // build msg to bank
            char msg[259];  // should be "balance <user>" which is 8 + 250 + 1 = 259 characters
            snprintf(msg, sizeof(msg), "balance %s", atm->user);

            // send request to bank
            atm_send(atm, msg, strlen(msg));

            char reply[1024];
            int n = atm_recv(atm, reply, sizeof(reply) - 1);
            if (n <= 0) return;
            reply[n] = '\0'; 
            printf("$%s\n", reply);      // Ensure that bank sends the reply without the $
        }
        else {
            printf("No user logged in\n");
        }
    }
    else if (strcmp(cmd, "end-session") == 0) {
        if (atm->logged_in) {
            atm->logged_in = false;
            // atm->authorized_session = false;
            strcpy(atm->prompt, "ATM: ");
            atm->user[0] = '\0';
            printf("User logged out\n");
            return;
        }
        else {
            printf("No user logged in\n");
        }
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
