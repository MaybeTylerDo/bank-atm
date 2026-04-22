/* 
 * The main program for the ATM.
 *
 * You are free to change this as necessary.
 */

#include "atm.h"
#include <stdio.h>
#include <stdlib.h>

int main()
{
    char user_input[1000];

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
