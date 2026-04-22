/* 
 * The main program for the ATM.
 *
 * You are free to change this as necessary.
 */

#include "atm.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    char user_input[1000];

    if (argc != 2 || !atm_load_init_file(argv[1])) {
        printf("Error opening ATM initialization file\n");
        return 64;
    }

    ATM *atm = atm_create();

    atm_print_prompt(atm);
    fflush(stdout);

    while (fgets(user_input, sizeof(user_input), stdin) != NULL)
    {
        atm_process_command(atm, user_input);
        atm_print_prompt(atm);
        fflush(stdout);
    }
	return EXIT_SUCCESS;
}
